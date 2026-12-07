// GalaxyVy Pay — TEST MODE sandbox.
// A demo of GalaxyVy's own payment gateway: merchant accounts and API keys, a card safe (tokens),
// a simulated bank, a double-entry ledger, hosted checkout and a merchant dashboard.
// It never touches Stripe and never handles real cards: only published test card numbers are accepted.
// Data lives in its own database (binding SBX_DB), separate from the live GalaxyVy database.

const BASE = "/sandbox";
const FEE_BPS = 300; // demo pricing: 3% per successful payment
const SETTLE_DAYS = 2; // money becomes available T+2
const CURRENCIES = { LKR: "Rs", USD: "$" };
const MIN_MINOR = { LKR: 10000, USD: 100 }; // Rs 100, $1
const MAX_MINOR = { LKR: 100000000, USD: 1000000 }; // Rs 1,000,000, $10,000

// The simulated bank. Only these numbers are accepted anywhere in the sandbox.
const TEST_CARDS = {
  "4242424242424242": { brand: "Visa", result: "approve", label: "Approved" },
  "5555555555554444": { brand: "Mastercard", result: "approve", label: "Approved" },
  "4000002500003155": { brand: "Visa", result: "otp", label: "Asks for a one-time code (use 123456)" },
  "4000000000000002": { brand: "Visa", result: "card_declined", label: "Declined by the bank" },
  "4000000000009995": { brand: "Visa", result: "insufficient_funds", label: "Declined: not enough money" },
  "4000000000000069": { brand: "Visa", result: "expired_card", label: "Declined: card expired" },
  "4000000000000127": { brand: "Visa", result: "incorrect_cvc", label: "Declined: wrong security code" }
};
const DECLINE_TEXT = {
  card_declined: "The bank declined this card.",
  insufficient_funds: "The card doesn't have enough money.",
  expired_card: "This card has expired.",
  incorrect_cvc: "The security code (CVC) is wrong.",
  authentication_failed: "The one-time code was wrong, so the bank declined the payment."
};

// ---------- small helpers ----------
const enc = new TextEncoder();
const now = () => new Date().toISOString();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const rand = (n) => { const a = new Uint8Array(n); crypto.getRandomValues(a); return hex(a); };
const sid = (prefix) => `${prefix}_${rand(12)}`;
const sha256 = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const escHtml = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

class HttpError extends Error { constructor(status, msg, code) { super(msg); this.status = status; this.code = code; } }
const bad = (msg, code = "invalid_request") => new HttpError(400, msg, code);

const SEC = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
  "X-Robots-Tag": "noindex, nofollow"
};
function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data, null, 2), { status, headers: { "Content-Type": "application/json; charset=utf-8", ...SEC, ...headers } });
}
const PAGE_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";
function html(body, status = 200) {
  return new Response(body, { status, headers: { "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": PAGE_CSP, ...SEC } });
}

async function hashPassword(pw, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" }, key, 256));
}
function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0;
}

// ---------- card safe (vault) ----------
// The card number is encrypted the moment it arrives and replaced by a one-time token.
// Only the token, brand and last 4 digits are ever used elsewhere; the number is never logged or returned.
async function vaultKey(env) {
  const raw = await crypto.subtle.digest("SHA-256", enc.encode("galaxyvy-pay-sandbox-vault:" + (env.SBX_VAULT_KEY || "test-mode-only")));
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}
async function seal(env, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await vaultKey(env), enc.encode(text));
  return b64(iv) + "." + b64(ct);
}
async function unseal(env, blob) {
  const [iv, ct] = blob.split(".");
  return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv) }, await vaultKey(env), unb64(ct)));
}
function luhn(num) {
  let sum = 0, alt = false;
  for (let i = num.length - 1; i >= 0; i--) { let d = +num[i]; if (alt) { d *= 2; if (d > 9) d -= 9; } sum += d; alt = !alt; }
  return sum % 10 === 0;
}

// ---------- simple rate limit ----------
async function limit(env, key, max, windowSec) {
  const t = Math.floor(Date.now() / 1000 / windowSec);
  const k = `${key}:${t}`;
  const r = await env.SBX_DB.prepare("INSERT INTO rate (k, n, exp) VALUES (?, 1, ?) ON CONFLICT(k) DO UPDATE SET n = n + 1 RETURNING n")
    .bind(k, (t + 1) * windowSec).first();
  if (Math.random() < 0.02) await env.SBX_DB.prepare("DELETE FROM rate WHERE exp < ?").bind(Math.floor(Date.now() / 1000)).run();
  if (r && r.n > max) throw new HttpError(429, "Too many tries. Wait a minute and try again.", "rate_limited");
}
const ipOf = (req) => req.headers.get("CF-Connecting-IP") || "local";

// ---------- audit trail ----------
async function logEvent(env, merchantId, type, paymentId, data) {
  await env.SBX_DB.prepare("INSERT INTO events (id, merchant_id, type, payment_id, data, created_at) VALUES (?,?,?,?,?,?)")
    .bind(sid("evt"), merchantId, type, paymentId || null, data ? JSON.stringify(data) : null, now()).run();
}

// ---------- merchants, sessions, keys ----------
async function newKeys(env, merchantId) {
  const sk = `gvp_sk_test_${rand(16)}`;
  const pk = `gvp_pk_test_${rand(12)}`;
  await env.SBX_DB.prepare("UPDATE merchants SET sk_hash = ?, sk_last4 = ?, pk = ? WHERE id = ?").bind(await sha256(sk), sk.slice(-4), pk, merchantId).run();
  return { secret_key: sk, publishable_key: pk };
}
async function startSession(env, merchantId) {
  const tok = rand(24);
  await env.SBX_DB.prepare("INSERT INTO sessions (token_hash, merchant_id, expires_at) VALUES (?,?,?)")
    .bind(await sha256(tok), merchantId, new Date(Date.now() + 7 * 864e5).toISOString()).run();
  return `gvp_sess=${tok}; Path=${BASE}; HttpOnly; Secure; SameSite=Lax; Max-Age=${7 * 86400}`;
}
async function sessionMerchant(env, req) {
  const m = /(?:^|;\s*)gvp_sess=([a-f0-9]{48})/.exec(req.headers.get("Cookie") || "");
  if (!m) return null;
  return env.SBX_DB.prepare("SELECT m.* FROM sessions s JOIN merchants m ON m.id = s.merchant_id WHERE s.token_hash = ? AND s.expires_at > ?")
    .bind(await sha256(m[1]), now()).first();
}
async function requireSession(env, req) {
  const m = await sessionMerchant(env, req);
  if (!m) throw new HttpError(401, "Please log in.", "unauthenticated");
  return m;
}
async function apiMerchant(env, req) {
  const m = /^Bearer\s+(gvp_sk_test_[a-f0-9]{32})$/.exec(req.headers.get("Authorization") || "");
  if (!m) throw new HttpError(401, "Missing or invalid secret key. Send: Authorization: Bearer gvp_sk_test_…", "unauthenticated");
  const r = await env.SBX_DB.prepare("SELECT * FROM merchants WHERE sk_hash = ?").bind(await sha256(m[1])).first();
  if (!r) throw new HttpError(401, "Unknown secret key.", "unauthenticated");
  return r;
}
// Browser calls from the dashboard and checkout must come from this site (blocks cross-site form posts)
function sameSite(req) {
  if (req.method === "GET" || req.method === "HEAD") return;
  const origin = req.headers.get("Origin");
  if (origin && origin !== new URL(req.url).origin) throw new HttpError(403, "Cross-site request blocked.", "forbidden");
  if (req.headers.get("X-Requested-With") !== "gvp") throw new HttpError(403, "Missing request header.", "forbidden");
}
async function body(req) {
  try { const b = await req.json(); return b && typeof b === "object" ? b : {}; } catch { return {}; }
}

// ---------- payments ----------
function parseAmount(amount, currency) {
  const cur = String(currency || "LKR").toUpperCase();
  if (!CURRENCIES[cur]) throw bad("Currency must be LKR or USD.");
  const n = Number(amount);
  if (!Number.isFinite(n) || n <= 0) throw bad("Amount must be a positive number (e.g. 1500 or 1500.50).");
  const minor = Math.round(n * 100);
  if (Math.abs(minor - n * 100) > 1e-6) throw bad("Amount can have at most 2 decimals.");
  if (minor < MIN_MINOR[cur]) throw bad(`Minimum is ${fmt(MIN_MINOR[cur], cur)}.`);
  if (minor > MAX_MINOR[cur]) throw bad(`Maximum is ${fmt(MAX_MINOR[cur], cur)}.`);
  return { minor, cur };
}
const fmt = (minor, cur) => `${CURRENCIES[cur] || cur} ${(minor / 100).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;

async function createPayment(env, req, merchant, b, source) {
  const { minor, cur } = parseAmount(b.amount, b.currency);
  const description = String(b.description || "").trim().slice(0, 200) || null;
  const email = b.customer_email ? String(b.customer_email).trim().toLowerCase().slice(0, 200) : null;
  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw bad("customer_email is not a valid email.");
  let returnUrl = null;
  if (b.return_url) {
    try { const u = new URL(String(b.return_url)); if (u.protocol !== "https:" && u.hostname !== "localhost") throw 0; returnUrl = u.toString(); }
    catch { throw bad("return_url must be an https:// address."); }
  }
  const id = sid("pay");
  const cs = `${id}_secret_${rand(12)}`;
  await env.SBX_DB.prepare(
    `INSERT INTO payments (id, merchant_id, amount_minor, currency, description, customer_email, return_url, status, client_secret, source, created_at)
     VALUES (?,?,?,?,?,?,?, 'requires_payment', ?, ?, ?)`
  ).bind(id, merchant.id, minor, cur, description, email, returnUrl, cs, source, now()).run();
  await logEvent(env, merchant.id, "payment.created", id, { amount: minor, currency: cur, source });
  return paymentView(await getPayment(env, id), new URL(req.url).origin, true);
}
const getPayment = (env, id) => env.SBX_DB.prepare("SELECT * FROM payments WHERE id = ?").bind(id).first();
function paymentView(p, origin, withSecret) {
  return {
    id: p.id, object: "payment", livemode: false,
    amount: p.amount_minor / 100, amount_minor: p.amount_minor, currency: p.currency,
    description: p.description, customer_email: p.customer_email, status: p.status,
    card: p.card_last4 ? { brand: p.card_brand, last4: p.card_last4 } : null,
    decline_code: p.decline_code || null, decline_message: p.decline_code ? DECLINE_TEXT[p.decline_code] || "Declined." : null,
    fee: p.fee_minor != null ? p.fee_minor / 100 : null, net: p.fee_minor != null ? (p.amount_minor - p.fee_minor) / 100 : null,
    refunded: (p.refunded_minor || 0) / 100, auth_code: p.auth_code || null,
    created_at: p.created_at, paid_at: p.paid_at || null, available_on: p.available_at || null,
    ...(withSecret ? { client_secret: p.client_secret, checkout_url: `${origin}${BASE}/pay/${p.id}#${p.client_secret}` } : {})
  };
}
async function checkoutPayment(env, id, cs) {
  const p = await getPayment(env, id);
  if (!p || !safeEqual(String(cs || ""), p.client_secret)) throw new HttpError(404, "Payment not found.", "not_found");
  return p;
}

// Tokenize: card details in, one-time token out. Real cards are refused.
async function tokenize(env, req, id, b) {
  await limit(env, "tok:" + ipOf(req), 30, 60);
  const p = await checkoutPayment(env, id, b.client_secret);
  if (p.status !== "requires_payment") throw bad("This payment can't take a card now.", "payment_state");
  const number = String(b.number || "").replace(/[\s-]/g, "");
  if (!/^\d{12,19}$/.test(number) || !luhn(number)) throw bad("That card number isn't valid.", "invalid_number");
  const card = TEST_CARDS[number];
  if (!card) throw bad("TEST MODE: only the test card numbers listed on this page work. Never type a real card here.", "test_cards_only");
  const em = /^(\d{1,2})\s*\/\s*(\d{2}|\d{4})$/.exec(String(b.exp || "").trim());
  if (!em) throw bad("Expiry must look like MM/YY.", "invalid_expiry");
  const mm = +em[1], yy = +(em[2].length === 2 ? "20" + em[2] : em[2]);
  if (mm < 1 || mm > 12) throw bad("Expiry month must be 01–12.", "invalid_expiry");
  if (new Date(Date.UTC(yy, mm, 1)) <= new Date()) throw bad("This expiry date is in the past.", "invalid_expiry");
  if (!/^\d{3,4}$/.test(String(b.cvc || ""))) throw bad("CVC must be 3 or 4 digits.", "invalid_cvc");
  await env.SBX_DB.prepare("DELETE FROM card_tokens WHERE expires_at < ?").bind(now()).run(); // unused tokens expire after 15 minutes
  const token = sid("tok");
  await env.SBX_DB.prepare("INSERT INTO card_tokens (token, payment_id, brand, last4, exp_month, exp_year, sealed, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)")
    .bind(token, p.id, card.brand, number.slice(-4), mm, yy, await seal(env, number), now(), new Date(Date.now() + 15 * 60e3).toISOString()).run();
  // The CVC is checked and dropped: it is never stored, as card rules require.
  return { token, brand: card.brand, last4: number.slice(-4) };
}

// The simulated bank: decides from the test card number, like a real card network would from the issuer's answer
function bankDecision(number) {
  const c = TEST_CARDS[number];
  if (!c) return { ok: false, code: "card_declined" };
  if (c.result === "approve") return { ok: true };
  if (c.result === "otp") return { otp: true };
  return { ok: false, code: c.result };
}

async function confirm(env, req, id, b) {
  await limit(env, "conf:" + ipOf(req), 30, 60);
  const p = await checkoutPayment(env, id, b.client_secret);
  if (p.status !== "requires_payment") throw bad("This payment was already completed.", "payment_state");
  const t = await env.SBX_DB.prepare("SELECT * FROM card_tokens WHERE token = ? AND payment_id = ? AND used_at IS NULL AND expires_at > ?").bind(String(b.token || ""), p.id, now()).first();
  if (!t) throw bad("This card token is missing, used or expired. Enter the card again.", "token_invalid");
  const used = await env.SBX_DB.prepare("UPDATE card_tokens SET used_at = ?, sealed = NULL WHERE token = ? AND used_at IS NULL").bind(now(), t.token).run();
  if (!used.meta.changes) throw bad("This card token was already used.", "token_invalid");
  const number = await unseal(env, t.sealed);
  const d = bankDecision(number);
  if (d.otp) {
    const otpTok = sid("otp");
    await env.SBX_DB.prepare("UPDATE payments SET status = 'requires_otp', card_brand = ?, card_last4 = ?, otp_ref = ? WHERE id = ? AND status = 'requires_payment'")
      .bind(t.brand, t.last4, otpTok, p.id).run();
    await logEvent(env, p.merchant_id, "payment.requires_otp", p.id, { brand: t.brand, last4: t.last4 });
    return { status: "requires_otp", message: "The bank sent a one-time code. (Test mode: the code is 123456.)" };
  }
  return finish(env, p, t.brand, t.last4, d);
}
async function submitOtp(env, req, id, b) {
  await limit(env, "otp:" + ipOf(req), 10, 60);
  const p = await checkoutPayment(env, id, b.client_secret);
  if (p.status !== "requires_otp") throw bad("This payment isn't waiting for a code.", "payment_state");
  const ok = String(b.otp || "").trim() === "123456";
  return finish(env, p, p.card_brand, p.card_last4, ok ? { ok: true } : { ok: false, code: "authentication_failed" });
}
async function finish(env, p, brand, last4, d) {
  const at = now();
  if (!d.ok) {
    await env.SBX_DB.prepare("UPDATE payments SET status = 'declined', card_brand = ?, card_last4 = ?, decline_code = ? WHERE id = ? AND status IN ('requires_payment','requires_otp')")
      .bind(brand, last4, d.code, p.id).run();
    await logEvent(env, p.merchant_id, "payment.declined", p.id, { code: d.code, brand, last4 });
    return { status: "declined", decline_code: d.code, message: DECLINE_TEXT[d.code] || "Declined." };
  }
  const fee = Math.round((p.amount_minor * FEE_BPS) / 10000);
  const net = p.amount_minor - fee;
  const availableAt = new Date(Date.now() + SETTLE_DAYS * 864e5).toISOString();
  const auth = String(Math.floor(100000 + Math.random() * 900000));
  const r = await env.SBX_DB.prepare(
    `UPDATE payments SET status = 'succeeded', card_brand = ?, card_last4 = ?, fee_minor = ?, paid_at = ?, available_at = ?, auth_code = ?
     WHERE id = ? AND status IN ('requires_payment','requires_otp')`
  ).bind(brand, last4, fee, at, availableAt, auth, p.id).run();
  if (!r.meta.changes) throw bad("This payment was already completed.", "payment_state");
  // Double-entry: money taken from the buyer's card = seller's share + our fee. Every set of rows adds up to zero.
  await postEntries(env, p.merchant_id, p.id, p.currency, "payment", [
    ["buyer_card", -p.amount_minor, at],
    ["merchant_balance", net, availableAt],
    ["platform_fees", fee, at]
  ]);
  await logEvent(env, p.merchant_id, "payment.succeeded", p.id, { amount: p.amount_minor, fee, net, brand, last4, auth_code: auth });
  return { status: "succeeded", auth_code: auth, return_url: p.return_url ? withParam(p.return_url, "payment_id", p.id) : null };
}
function withParam(u, k, v) { const x = new URL(u); x.searchParams.set(k, v); return x.toString(); }
async function postEntries(env, merchantId, paymentId, currency, kind, rows) {
  if (rows.reduce((s, r) => s + r[1], 0) !== 0) throw new Error("Ledger rows must add up to zero");
  const group = sid("txn");
  await env.SBX_DB.batch(rows.map(([account, amt, availableAt]) => env.SBX_DB.prepare(
    "INSERT INTO ledger (id, txn_group, merchant_id, payment_id, account, amount_minor, currency, kind, available_at, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)"
  ).bind(sid("le"), group, merchantId, paymentId, account, amt, currency, kind, availableAt, now())));
}

async function refund(env, merchant, id, b) {
  const p = await getPayment(env, id);
  if (!p || p.merchant_id !== merchant.id) throw new HttpError(404, "Payment not found.", "not_found");
  if (!["succeeded", "partially_refunded"].includes(p.status)) throw bad("Only successful payments can be refunded.", "payment_state");
  const left = p.amount_minor - (p.refunded_minor || 0);
  const amt = b.amount == null || b.amount === "" ? left : Math.round(Number(b.amount) * 100);
  if (!Number.isFinite(amt) || amt <= 0) throw bad("Refund amount must be positive.");
  if (amt > left) throw bad(`You can refund at most ${fmt(left, p.currency)}.`);
  // The fee is returned in proportion, so a full refund costs the seller nothing extra in this demo
  const feeBack = Math.round(((p.fee_minor || 0) * amt) / p.amount_minor);
  const full = amt === left;
  const r = await env.SBX_DB.prepare("UPDATE payments SET refunded_minor = COALESCE(refunded_minor,0) + ?, status = ? WHERE id = ? AND COALESCE(refunded_minor,0) = ?")
    .bind(amt, full ? "refunded" : "partially_refunded", p.id, p.refunded_minor || 0).run();
  if (!r.meta.changes) throw bad("Another refund just happened. Refresh and try again.");
  const at = now();
  // Not yet settled: the refund comes out of the pending money for this payment; already settled: out of the available balance
  const from = p.available_at && p.available_at > at ? p.available_at : at;
  await postEntries(env, merchant.id, p.id, p.currency, "refund", [
    ["merchant_balance", -(amt - feeBack), from],
    ["platform_fees", -feeBack, at],
    ["buyer_card", amt, at]
  ]);
  await logEvent(env, merchant.id, "payment.refunded", p.id, { amount: amt, fee_returned: feeBack });
  return { ok: true, refunded: amt / 100, status: full ? "refunded" : "partially_refunded" };
}

async function balance(env, merchantId) {
  const rows = (await env.SBX_DB.prepare(
    `SELECT currency,
       SUM(CASE WHEN account = 'merchant_balance' AND available_at <= ?2 THEN amount_minor ELSE 0 END) AS available,
       SUM(CASE WHEN account = 'merchant_balance' AND available_at > ?2 THEN amount_minor ELSE 0 END) AS pending,
       SUM(CASE WHEN account = 'platform_fees' THEN amount_minor ELSE 0 END) AS fees
     FROM ledger WHERE merchant_id = ?1 GROUP BY currency`
  ).bind(merchantId, now()).all()).results;
  const vol = (await env.SBX_DB.prepare(
    `SELECT currency, COUNT(*) AS n, SUM(amount_minor) AS gross FROM payments WHERE merchant_id = ? AND status IN ('succeeded','partially_refunded','refunded') GROUP BY currency`
  ).bind(merchantId).all()).results;
  return Object.keys(CURRENCIES).map((c) => {
    const r = rows.find((x) => x.currency === c) || {}, v = vol.find((x) => x.currency === c) || {};
    return { currency: c, available: (r.available || 0) / 100, pending: (r.pending || 0) / 100, fees_paid: (r.fees || 0) / 100, successful_payments: v.n || 0, gross: (v.gross || 0) / 100 };
  });
}

// ---------- router ----------
export async function handleSandbox(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const m = request.method;
  if (!env.SBX_DB) return json({ error: { message: "Sandbox database is not connected." } }, 503);
  try {
    // pages
    if (m === "GET" || m === "HEAD") {
      if (path === BASE) return html(landingPage(url.origin));
      if (path === BASE + "/dashboard") return html(dashboardPage());
      const pm = /^\/sandbox\/pay\/(pay_[a-f0-9]{24})$/.exec(path);
      if (pm) return html(checkoutPage(pm[1]));
    }
    // public API (secret key)
    if (path === BASE + "/v1/payments" && m === "POST") {
      const mer = await apiMerchant(env, request);
      await limit(env, "api:" + mer.id, 120, 60);
      return json(await createPayment(env, request, mer, await body(request), "api"), 201);
    }
    let am = /^\/sandbox\/v1\/payments\/(pay_[a-f0-9]{24})(\/refund)?$/.exec(path);
    if (am) {
      const mer = await apiMerchant(env, request);
      if (am[2] && m === "POST") return json(await refund(env, mer, am[1], await body(request)));
      if (!am[2] && m === "GET") {
        const p = await getPayment(env, am[1]);
        if (!p || p.merchant_id !== mer.id) throw new HttpError(404, "Payment not found.", "not_found");
        return json(paymentView(p, url.origin, false));
      }
    }
    if (path === BASE + "/v1/balance" && m === "GET") return json({ object: "balance", livemode: false, balances: await balance(env, (await apiMerchant(env, request)).id) });

    // hosted checkout (client secret)
    let cm = /^\/sandbox\/c\/(pay_[a-f0-9]{24})(?:\/(info|tokenize|confirm|otp))$/.exec(path);
    if (cm) {
      sameSite(request);
      const b = m === "POST" ? await body(request) : { client_secret: url.searchParams.get("cs") };
      if (cm[2] === "info" && m === "GET") {
        const p = await checkoutPayment(env, cm[1], b.client_secret);
        const mer = await env.SBX_DB.prepare("SELECT business_name FROM merchants WHERE id = ?").bind(p.merchant_id).first();
        return json({ merchant: mer?.business_name || "Merchant", amount: p.amount_minor / 100, currency: p.currency, symbol: CURRENCIES[p.currency], description: p.description, status: p.status, card: p.card_last4 ? { brand: p.card_brand, last4: p.card_last4 } : null, return_url: p.status === "succeeded" && p.return_url ? withParam(p.return_url, "payment_id", p.id) : null, test_cards: Object.entries(TEST_CARDS).map(([n, c]) => ({ number: n.replace(/(\d{4})(?=\d)/g, "$1 "), brand: c.brand, label: c.label })) });
      }
      if (m === "POST" && cm[2] === "tokenize") return json(await tokenize(env, request, cm[1], b));
      if (m === "POST" && cm[2] === "confirm") return json(await confirm(env, request, cm[1], b));
      if (m === "POST" && cm[2] === "otp") return json(await submitOtp(env, request, cm[1], b));
    }

    // dashboard API (session cookie)
    if (path.startsWith(BASE + "/api/")) {
      sameSite(request);
      const r = path.slice((BASE + "/api").length);
      if (r === "/signup" && m === "POST") {
        await limit(env, "signup:" + ipOf(request), 5, 3600);
        const b = await body(request);
        const email = String(b.email || "").trim().toLowerCase();
        const name = String(b.business_name || "").trim().slice(0, 80);
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw bad("Enter a valid email.");
        if (String(b.password || "").length < 8) throw bad("Password must be at least 8 characters.");
        if (name.length < 2) throw bad("Enter your business name.");
        const salt = rand(16), id = sid("mer");
        const ins = await env.SBX_DB.prepare("INSERT OR IGNORE INTO merchants (id, email, pass_hash, salt, business_name, created_at) VALUES (?,?,?,?,?,?)")
          .bind(id, email, await hashPassword(String(b.password), salt), salt, name, now()).run();
        if (!ins.meta.changes) throw bad("This email already has a sandbox account. Log in instead.");
        const keys = await newKeys(env, id);
        await logEvent(env, id, "merchant.created", null, null);
        return json({ ok: true, keys }, 201, { "Set-Cookie": await startSession(env, id) });
      }
      if (r === "/login" && m === "POST") {
        await limit(env, "login:" + ipOf(request), 10, 300);
        const b = await body(request);
        const mer = await env.SBX_DB.prepare("SELECT * FROM merchants WHERE email = ?").bind(String(b.email || "").trim().toLowerCase()).first();
        const ok = mer && safeEqual(await hashPassword(String(b.password || ""), mer.salt), mer.pass_hash);
        if (!ok) throw new HttpError(401, "Wrong email or password.", "bad_login");
        return json({ ok: true }, 200, { "Set-Cookie": await startSession(env, mer.id) });
      }
      if (r === "/logout" && m === "POST") {
        const c = /(?:^|;\s*)gvp_sess=([a-f0-9]{48})/.exec(request.headers.get("Cookie") || "");
        if (c) await env.SBX_DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(c[1])).run();
        return json({ ok: true }, 200, { "Set-Cookie": `gvp_sess=; Path=${BASE}; HttpOnly; Secure; SameSite=Lax; Max-Age=0` });
      }
      const mer = await requireSession(env, request);
      if (r === "/me" && m === "GET") return json({ id: mer.id, email: mer.email, business_name: mer.business_name, publishable_key: mer.pk, secret_key_hint: `gvp_sk_test_…${mer.sk_last4}`, fee_percent: FEE_BPS / 100, settle_days: SETTLE_DAYS, currencies: Object.keys(CURRENCIES) });
      if (r === "/keys/roll" && m === "POST") { const keys = await newKeys(env, mer.id); await logEvent(env, mer.id, "keys.rolled", null, null); return json({ ok: true, keys }); }
      if (r === "/balance" && m === "GET") return json({ balances: await balance(env, mer.id) });
      if (r === "/payments" && m === "POST") return json(await createPayment(env, request, mer, await body(request), "dashboard"), 201);
      if (r === "/payments" && m === "GET") {
        const rows = (await env.SBX_DB.prepare("SELECT * FROM payments WHERE merchant_id = ? ORDER BY created_at DESC LIMIT 100").bind(mer.id).all()).results;
        return json({ payments: rows.map((p) => paymentView(p, url.origin, p.status === "requires_payment")) });
      }
      const rm = /^\/payments\/(pay_[a-f0-9]{24})\/refund$/.exec(r);
      if (rm && m === "POST") return json(await refund(env, mer, rm[1], await body(request)));
      if (r === "/ledger" && m === "GET") {
        const rows = (await env.SBX_DB.prepare("SELECT txn_group, payment_id, account, amount_minor, currency, kind, available_at, created_at FROM ledger WHERE merchant_id = ? ORDER BY created_at DESC, txn_group, account LIMIT 300").bind(mer.id).all()).results;
        const check = await env.SBX_DB.prepare("SELECT COALESCE(SUM(amount_minor),0) AS s, COUNT(*) AS n FROM ledger WHERE merchant_id = ?").bind(mer.id).first();
        return json({ entries: rows.map((x) => ({ ...x, amount: x.amount_minor / 100 })), balanced: check.s === 0, rows: check.n });
      }
      if (r === "/events" && m === "GET") {
        const rows = (await env.SBX_DB.prepare("SELECT type, payment_id, data, created_at FROM events WHERE merchant_id = ? ORDER BY created_at DESC LIMIT 200").bind(mer.id).all()).results;
        return json({ events: rows.map((e) => ({ ...e, data: e.data ? JSON.parse(e.data) : null })) });
      }
    }
    return json({ error: { message: "Not found.", code: "not_found" } }, 404);
  } catch (e) {
    if (e instanceof HttpError) return json({ error: { message: e.message, code: e.code } }, e.status);
    console.error("sandbox", e?.stack || e);
    return json({ error: { message: "Something went wrong in the sandbox.", code: "server_error" } }, 500);
  }
}

// ---------- pages ----------
const FONT = `<link rel="preload" href="/fonts/plus-jakarta-sans.woff2" as="font" type="font/woff2" crossorigin><style>@font-face{font-family:'Plus Jakarta Sans';src:url('/fonts/plus-jakarta-sans.woff2') format('woff2');font-weight:100 900;font-display:swap}</style>`;
const BASE_CSS = `
*{box-sizing:border-box}html,body{margin:0}
body{font-family:'Plus Jakarta Sans',system-ui,sans-serif;background:#f6f7f9;color:#18181b;font-size:15px;line-height:1.5}
a{color:#2563eb}
.test{background:#fff4e5;color:#8a4b00;border-bottom:1px solid #f3d3a5;text-align:center;font-size:.8rem;font-weight:700;padding:.45rem 1rem;letter-spacing:.01em}
.test b{background:#f59e0b;color:#fff;border-radius:4px;padding:.05rem .4rem;margin-right:.4rem;font-size:.7rem;letter-spacing:.06em}
.wrap{max-width:1080px;margin:0 auto;padding:1.5rem 1.25rem 3rem}
.brand{font-weight:800;font-size:1.15rem;letter-spacing:-.01em;display:flex;align-items:center;gap:.5rem;color:#18181b;text-decoration:none}
.brand i{width:10px;height:10px;border-radius:50%;background:#2563eb;display:inline-block}
.brand span{font-weight:600;color:#71717a}
.card{background:#fff;border:1px solid #e4e4e7;border-radius:14px;padding:1.25rem}
h1{font-size:2rem;line-height:1.15;letter-spacing:-.02em;margin:.2rem 0 .6rem}
h2{font-size:1.1rem;margin:0 0 .75rem}
label{display:block;font-size:.72rem;font-weight:700;color:#52525b;text-transform:uppercase;letter-spacing:.05em;margin:.8rem 0 .3rem}
input,select{width:100%;font:inherit;padding:.65rem .75rem;border:1px solid #d4d4d8;border-radius:10px;background:#fff;color:#18181b}
input:focus,select:focus,button:focus-visible,a:focus-visible{outline:2px solid #2563eb;outline-offset:1px}
button{font:inherit;font-weight:700;border:0;border-radius:10px;padding:.7rem 1rem;cursor:pointer;background:#2563eb;color:#fff}
button.ghost{background:#fff;color:#18181b;border:1px solid #d4d4d8}
button:disabled{opacity:.55;cursor:wait}
.err{color:#b91c1c;font-size:.85rem;margin-top:.6rem;min-height:1.2em}
.muted{color:#71717a}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.84rem}
pre{background:#18181b;color:#e4e4e7;border-radius:10px;padding:1rem;overflow:auto;font-size:.8rem;line-height:1.55}
`;

function landingPage(origin) {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>GalaxyVy Pay — Test mode sandbox</title><meta name="robots" content="noindex">${FONT}<style>${BASE_CSS}
.hero{display:grid;grid-template-columns:1.1fr .9fr;gap:2rem;align-items:center;margin:1.5rem 0 2rem}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:1rem}
.step b{display:inline-flex;width:26px;height:26px;border-radius:50%;background:#eff6ff;color:#2563eb;align-items:center;justify-content:center;font-size:.8rem;margin-bottom:.4rem}
.flow{display:flex;flex-direction:column;gap:.5rem}
.flow div{background:#fff;border:1px solid #e4e4e7;border-radius:10px;padding:.6rem .8rem;font-size:.88rem}
.flow div.us{border-color:#93c5fd;background:#eff6ff}
.flow div.sim{border-style:dashed}
.cta{display:flex;gap:.6rem;flex-wrap:wrap;margin-top:1rem}
.cta a{display:inline-block;text-decoration:none;font-weight:700;border-radius:10px;padding:.7rem 1.1rem;background:#2563eb;color:#fff}
.cta a.g{background:#fff;color:#18181b;border:1px solid #d4d4d8}
table{width:100%;border-collapse:collapse;font-size:.86rem}td,th{text-align:left;padding:.45rem .5rem;border-bottom:1px solid #f0f0f2}
@media(max-width:800px){.hero,.grid{grid-template-columns:1fr}h1{font-size:1.6rem}}
</style></head><body>
<div class="test"><b>TEST MODE</b>No real cards, no real money. This is a demo of GalaxyVy's own payment system.</div>
<div class="wrap">
<a class="brand" href="${BASE}"><i></i>GalaxyVy <span>Pay</span></a>
<div class="hero"><div>
<h1>Accept payments with GalaxyVy Pay</h1>
<p class="muted">A working demo of a payment gateway built by GalaxyVy: hosted checkout, a card safe that never keeps card numbers in readable form, a bank connection (simulated here), a double-entry ledger, refunds, an audit trail and a merchant dashboard with API keys.</p>
<div class="cta"><a href="${BASE}/dashboard">Open the merchant dashboard</a><a class="g" href="#api">Read the API</a></div>
</div>
<div class="flow" aria-label="How a payment moves">
<div>1. Buyer enters a card on the GalaxyVy Pay checkout</div>
<div class="us">2. Card safe swaps the number for a one-time token</div>
<div class="sim">3. Partner bank asks Visa / Mastercard / LankaPay <span class="muted">(simulated in test mode)</span></div>
<div class="us">4. Approved → ledger records buyer, fee and seller amounts</div>
<div class="us">5. Seller's money settles after ${SETTLE_DAYS} days</div>
</div></div>

<div class="grid">
<div class="card step"><b>1</b><h2>Create a test account</h2><p class="muted">Get a merchant dashboard and test API keys in seconds.</p></div>
<div class="card step"><b>2</b><h2>Make a payment link</h2><p class="muted">Enter an amount, open the checkout and pay with a test card.</p></div>
<div class="card step"><b>3</b><h2>Watch the money move</h2><p class="muted">See the balance, ledger and audit trail update. Refund in one click.</p></div>
</div>

<h2 style="margin-top:2rem">Test cards</h2>
<div class="card"><table><tr><th>Card number</th><th>Brand</th><th>What happens</th></tr>
${Object.entries(TEST_CARDS).map(([n, c]) => `<tr><td class="mono">${n.replace(/(\d{4})(?=\d)/g, "$1 ")}</td><td>${c.brand}</td><td>${escHtml(c.label)}</td></tr>`).join("")}
</table><p class="muted" style="font-size:.82rem;margin:.6rem 0 0">Use any future expiry (e.g. 12/30) and any 3-digit CVC. Any other number is refused: real cards never work here.</p></div>

<h2 id="api" style="margin-top:2rem">API (test mode)</h2>
<div class="card">
<p class="muted" style="margin-top:0">Create a payment from your server with your secret key, then send the buyer to <code>checkout_url</code>.</p>
<pre>curl ${escHtml(origin)}${BASE}/v1/payments \\
  -H "Authorization: Bearer gvp_sk_test_…" \\
  -H "Content-Type: application/json" \\
  -d '{"amount": 2500, "currency": "LKR", "description": "Order #1001",
       "customer_email": "buyer@example.com", "return_url": "https://yourshop.lk/thanks"}'</pre>
<table>
<tr><td class="mono">POST ${BASE}/v1/payments</td><td>Create a payment (amount, currency LKR/USD, description, customer_email, return_url)</td></tr>
<tr><td class="mono">GET ${BASE}/v1/payments/:id</td><td>Check its status: requires_payment, requires_otp, succeeded, declined, refunded</td></tr>
<tr><td class="mono">POST ${BASE}/v1/payments/:id/refund</td><td>Refund all, or send {"amount": 500} for part</td></tr>
<tr><td class="mono">GET ${BASE}/v1/balance</td><td>Available, pending and fees, per currency</td></tr>
</table></div>
<p class="muted" style="font-size:.8rem;margin-top:2rem">GalaxyVy Pay is not yet a licensed payment service. This sandbox exists to demonstrate the system to partner banks and the Central Bank of Sri Lanka. Live payments on galaxyvy.com are processed by Stripe.</p>
</div></body></html>`;
}

function checkoutPage(id) {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pay — GalaxyVy Pay (test mode)</title><meta name="robots" content="noindex">${FONT}<style>${BASE_CSS}
.box{max-width:430px;margin:1.5rem auto;padding:0 1rem}
.sum{background:#18181b;color:#fff;border-radius:14px 14px 0 0;padding:1.25rem}
.sum .m{font-size:.85rem;color:#a1a1aa}.sum .a{font-size:2rem;font-weight:800;margin:.2rem 0}.sum .d{color:#d4d4d8;font-size:.9rem}
.pay{border-radius:0 0 14px 14px;border-top:0}
.row{display:grid;grid-template-columns:1fr 1fr;gap:.6rem}
.tc{margin-top:1rem;border:1px dashed #f3d3a5;background:#fffaf2;border-radius:10px;padding:.6rem .7rem;font-size:.8rem}
.tc button{display:flex;justify-content:space-between;width:100%;background:none;color:#18181b;padding:.3rem .2rem;border-radius:6px;font-weight:500;text-align:left;gap:.5rem}
.tc button:hover{background:#fdf0dc}.tc .mono{font-weight:700}
.done{text-align:center;padding:1.5rem .5rem}.done .ic{font-size:2.4rem}
.lock{text-align:center;font-size:.75rem;color:#71717a;margin-top:.8rem}
.hide{display:none}
</style></head><body>
<div class="test"><b>TEST MODE</b>Use a test card below. Never type a real card here.</div>
<div class="box">
<a class="brand" href="${BASE}" style="margin:0 0 1rem"><i></i>GalaxyVy <span>Pay</span></a>
<div id="load" class="card">Loading…</div>
<div id="main" class="hide">
<div class="sum"><div class="m" id="mer"></div><div class="a" id="amt"></div><div class="d" id="desc"></div></div>
<div class="card pay" id="form">
<form id="f" autocomplete="off" novalidate>
<label for="num">Card number</label><input id="num" inputmode="numeric" placeholder="4242 4242 4242 4242" maxlength="23" required>
<div class="row"><div><label for="exp">Expiry</label><input id="exp" placeholder="MM/YY" maxlength="7" required></div>
<div><label for="cvc">CVC</label><input id="cvc" inputmode="numeric" placeholder="123" maxlength="4" required></div></div>
<button id="btn" type="submit" style="width:100%;margin-top:1rem">Pay</button>
<div class="err" id="err" role="alert"></div>
</form>
<form id="otpf" class="hide" novalidate>
<p style="margin-top:0"><b>Your bank sent a one-time code</b><br><span class="muted" id="otpmsg"></span></p>
<label for="otp">One-time code</label><input id="otp" inputmode="numeric" maxlength="6" placeholder="123456">
<button type="submit" id="otpbtn" style="width:100%;margin-top:1rem">Confirm</button>
<div class="err" id="otperr" role="alert"></div>
</form>
<div class="tc" id="tc"><b>Test cards</b> (tap to fill)<div id="tcl"></div></div>
<div class="lock">🔒 Card numbers are swapped for a token straight away and never kept in readable form.</div>
</div>
<div class="card pay hide" id="res"></div>
</div></div>
<script>
const ID=${JSON.stringify(id)}, CS=location.hash.slice(1);
const $=s=>document.getElementById(s);
const H={'Content-Type':'application/json','X-Requested-With':'gvp'};
const post=(p,b)=>fetch('${BASE}/c/'+ID+'/'+p,{method:'POST',headers:H,body:JSON.stringify({client_secret:CS,...b})}).then(async r=>{const j=await r.json();if(!r.ok)throw new Error(j.error?.message||'Error');return j;});
const money=(a,c,s)=>s+' '+Number(a).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2});
let info;
function result(ok,title,text,ret){
  $('form').classList.add('hide');const r=$('res');r.classList.remove('hide');
  r.innerHTML='<div class="done"><div class="ic">'+(ok?'✅':'❌')+'</div><h2></h2><p class="muted"></p></div>';
  r.querySelector('h2').textContent=title;r.querySelector('p').textContent=text;
  if(ok&&ret){const a=document.createElement('a');a.href=ret;a.textContent='Return to the shop';r.querySelector('.done').appendChild(a);}
  if(!ok){const b=document.createElement('button');b.className='ghost';b.textContent='Try another card';b.onclick=()=>location.reload();r.querySelector('.done').appendChild(b);}
}
(async()=>{
  try{
    const r=await fetch('${BASE}/c/'+ID+'/info?cs='+encodeURIComponent(CS),{headers:{'X-Requested-With':'gvp'}});
    info=await r.json(); if(!r.ok) throw new Error(info.error?.message||'Payment not found');
    $('load').classList.add('hide');$('main').classList.remove('hide');
    $('mer').textContent='Pay '+info.merchant;$('amt').textContent=money(info.amount,info.currency,info.symbol);$('desc').textContent=info.description||'';
    $('btn').textContent='Pay '+money(info.amount,info.currency,info.symbol);
    info.test_cards.forEach(c=>{const b=document.createElement('button');b.type='button';b.innerHTML='<span class="mono"></span><span></span>';b.children[0].textContent=c.number;b.children[1].textContent=c.brand+' · '+c.label;b.onclick=()=>{$('num').value=c.number;$('exp').value='12/30';$('cvc').value='123';$('err').textContent='';$('num').focus();};$('tcl').appendChild(b);});
    if(info.status==='succeeded'||info.status==='refunded'||info.status==='partially_refunded') result(true,'Payment complete','This payment was already made.',info.return_url);
    else if(info.status==='declined') result(false,'Payment declined','This payment was declined. Ask the shop for a new link.');
    else if(info.status==='requires_otp') showOtp('Enter the code to finish. (Test mode: 123456)');
  }catch(e){$('load').textContent=e.message;}
})();
$('num').addEventListener('input',e=>{const v=e.target.value.replace(/\\D/g,'').slice(0,19);e.target.value=v.replace(/(\\d{4})(?=\\d)/g,'$1 ');});
$('exp').addEventListener('input',e=>{let v=e.target.value.replace(/\\D/g,'').slice(0,4);if(v.length>2)v=v.slice(0,2)+'/'+v.slice(2);e.target.value=v;});
function showOtp(msg){$('f').classList.add('hide');$('tc').classList.add('hide');$('otpf').classList.remove('hide');$('otpmsg').textContent=msg;$('otp').focus();}
function after(r){
  if(r.status==='succeeded') result(true,'Payment successful','Approved by the bank. Authorisation code '+r.auth_code+'.',r.return_url);
  else if(r.status==='requires_otp') showOtp(r.message);
  else result(false,'Payment declined',r.message);
}
$('f').onsubmit=async e=>{e.preventDefault();$('err').textContent='';$('btn').disabled=true;
  try{const t=await post('tokenize',{number:$('num').value,exp:$('exp').value,cvc:$('cvc').value});
    $('num').value='';$('cvc').value='';
    after(await post('confirm',{token:t.token}));
  }catch(x){$('err').textContent=x.message;}finally{$('btn').disabled=false;}};
$('otpf').onsubmit=async e=>{e.preventDefault();$('otperr').textContent='';$('otpbtn').disabled=true;
  try{after(await post('otp',{otp:$('otp').value}));}catch(x){$('otperr').textContent=x.message;}finally{$('otpbtn').disabled=false;}};
</script></body></html>`;
}

function dashboardPage() {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Dashboard — GalaxyVy Pay (test mode)</title><meta name="robots" content="noindex">${FONT}<style>${BASE_CSS}
.top{display:flex;justify-content:space-between;align-items:center;gap:1rem;margin-bottom:1.2rem}
.auth{max-width:400px;margin:2rem auto}
.tabs{display:flex;gap:.3rem;border-bottom:1px solid #e4e4e7;margin:1rem 0;overflow-x:auto}
.tabs button{background:none;color:#52525b;border-radius:0;border-bottom:2px solid transparent;padding:.6rem .8rem;font-weight:600;white-space:nowrap}
.tabs button.on{color:#2563eb;border-bottom-color:#2563eb}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:.8rem}
.stat .k{font-size:.72rem;font-weight:700;color:#71717a;text-transform:uppercase;letter-spacing:.05em}.stat .v{font-size:1.35rem;font-weight:800;margin-top:.2rem}
.stat .s{font-size:.78rem;color:#71717a}
table{width:100%;border-collapse:collapse;font-size:.86rem}td,th{text-align:left;padding:.55rem .5rem;border-bottom:1px solid #f0f0f2;vertical-align:top}
th{font-size:.7rem;text-transform:uppercase;letter-spacing:.05em;color:#71717a}
.chip{display:inline-block;font-size:.72rem;font-weight:700;border-radius:999px;padding:.1rem .55rem;background:#f4f4f5;color:#3f3f46}
.chip.succeeded{background:#dcfce7;color:#166534}.chip.declined{background:#fee2e2;color:#991b1b}
.chip.refunded,.chip.partially_refunded{background:#e0e7ff;color:#3730a3}.chip.requires_otp{background:#fef3c7;color:#92400e}
.num{text-align:right;font-variant-numeric:tabular-nums}.neg{color:#b91c1c}
.link{display:flex;gap:.6rem;flex-wrap:wrap;align-items:end}.link>div{flex:1;min-width:140px}
.keybox{background:#f4f4f5;border-radius:10px;padding:.7rem .8rem;word-break:break-all}
.hide{display:none}.small{font-size:.8rem}
.scroll{overflow-x:auto}
@media(max-width:800px){.stats{grid-template-columns:1fr 1fr}}
</style></head><body>
<div class="test"><b>TEST MODE</b>Demo merchant dashboard. No real money moves.</div>
<div class="wrap">
<div class="top"><a class="brand" href="${BASE}"><i></i>GalaxyVy <span>Pay</span></a><div id="who" class="small muted"></div></div>

<div id="loading" class="card" style="max-width:400px;margin:2rem auto;text-align:center">Loading the dashboard…</div>
<div id="fatal" class="card hide" style="max-width:520px;margin:1rem auto;border-color:#fca5a5;color:#991b1b" role="alert"></div>
<div id="authv" class="auth hide"><div class="card">
<h2 id="at">Create a test merchant account</h2>
<form id="af" novalidate>
<div id="bn"><label for="biz">Business name</label><input id="biz" placeholder="Hill Country Tea"></div>
<label for="em">Email</label><input id="em" type="email" placeholder="you@shop.lk" autocomplete="username">
<label for="pw">Password</label><input id="pw" type="password" placeholder="8+ characters" autocomplete="current-password">
<button type="submit" id="ab" style="width:100%;margin-top:1rem">Create account</button>
<div class="err" id="ae" role="alert"></div></form>
<p class="small muted" style="text-align:center;margin-bottom:0"><a href="#" id="sw">Already have one? Log in</a></p>
<p class="small muted">This sandbox account is separate from your GalaxyVy shop account.</p>
</div></div>

<div id="app" class="hide">
<div class="tabs" role="tablist">
<button class="on" data-t="home">Overview</button><button data-t="pay">Payments</button><button data-t="ledger">Ledger</button><button data-t="events">Audit trail</button><button data-t="keys">API keys</button>
</div>

<section id="t-home">
<div class="stats" id="stats"></div>
<div class="card" style="margin-top:1rem"><h2>Create a payment link</h2>
<form id="lf" class="link" novalidate>
<div><label for="la">Amount</label><input id="la" inputmode="decimal" placeholder="2500"></div>
<div style="max-width:110px"><label for="lc">Currency</label><select id="lc"><option>LKR</option><option>USD</option></select></div>
<div style="flex:2"><label for="ld">Description</label><input id="ld" placeholder="Order #1001 — Ceylon tea"></div>
<div style="flex:0"><button type="submit" id="lb">Create</button></div>
</form><div class="err" id="le" role="alert"></div>
<div id="lout" class="hide small" style="margin-top:.6rem">Link ready: <a id="lurl" target="_blank" rel="noopener">open checkout ↗</a> <button type="button" class="ghost small" id="lcopy" style="padding:.3rem .6rem;margin-left:.4rem">Copy</button></div>
</div>
<p class="small muted">Fee in this demo: <span id="feep"></span>% per successful payment. Money settles <span id="setd"></span> days after payment.</p>
</section>

<section id="t-pay" class="hide"><div class="card scroll"><table><thead><tr><th>Date</th><th>Description</th><th>Card</th><th>Status</th><th class="num">Amount</th><th class="num">Fee</th><th></th></tr></thead><tbody id="pl"></tbody></table></div></section>

<section id="t-ledger" class="hide"><div class="card scroll">
<p class="small" style="margin-top:0" id="lbal"></p>
<table><thead><tr><th>Date</th><th>Type</th><th>Account</th><th>Payment</th><th class="num">Amount</th><th>Available</th></tr></thead><tbody id="ll"></tbody></table></div></section>

<section id="t-events" class="hide"><div class="card scroll"><table><thead><tr><th>Time</th><th>Event</th><th>Payment</th><th>Details</th></tr></thead><tbody id="el"></tbody></table></div></section>

<section id="t-keys" class="hide"><div class="card">
<h2>Your test API keys</h2>
<label>Publishable key</label><div class="keybox mono" id="pk"></div>
<label>Secret key</label><div class="keybox mono" id="sk"></div>
<p class="small muted">The full secret key is shown only once, when it is created. Keep it on your server, never in a web page.</p>
<button type="button" class="ghost" id="roll">Make a new secret key</button>
<h2 style="margin-top:1.5rem">Try it</h2><pre id="curl"></pre>
</div></section>
</div></div>
<script>
const B='${BASE}', $=s=>document.getElementById(s);
function fatal(msg){const f=$('fatal');f.classList.remove('hide');f.textContent='Something went wrong: '+msg+' — please send a screenshot of this.';$('loading').classList.add('hide');}
window.addEventListener('error',e=>fatal(e.message||'script error'));
window.addEventListener('unhandledrejection',e=>fatal(e.reason&&e.reason.message||String(e.reason)));
const H={'Content-Type':'application/json','X-Requested-With':'gvp'};
const api=(p,o={})=>fetch(B+'/api'+p,{...o,headers:{...H,...(o.headers||{})}}).then(async r=>{const j=await r.json().catch(()=>({}));if(!r.ok){const e=new Error(j.error?.message||'Error');e.status=r.status;throw e;}return j;});
const SYM={LKR:'Rs',USD:'$'};
const money=(a,c)=>(a<0?'−':'')+(SYM[c]||c)+' '+Math.abs(a).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2});
const when=s=>new Date(s).toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'});
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let me, signup=true, freshKey=null;
$('sw').onclick=e=>{e.preventDefault();signup=!signup;$('at').textContent=signup?'Create a test merchant account':'Log in to the sandbox';$('bn').classList.toggle('hide',!signup);$('ab').textContent=signup?'Create account':'Log in';$('sw').textContent=signup?'Already have one? Log in':'New here? Create a test account';$('ae').textContent='';};
$('af').onsubmit=async e=>{e.preventDefault();$('ae').textContent='';$('ab').disabled=true;
  try{const r=await api(signup?'/signup':'/login',{method:'POST',body:JSON.stringify({business_name:$('biz').value,email:$('em').value,password:$('pw').value})});
    if(r.keys)freshKey=r.keys.secret_key; await boot(); if(freshKey) show('keys');
  }catch(x){$('ae').textContent=x.message;}finally{$('ab').disabled=false;}};
document.querySelectorAll('.tabs button').forEach(b=>b.onclick=()=>show(b.dataset.t));
function show(t){document.querySelectorAll('.tabs button').forEach(b=>b.classList.toggle('on',b.dataset.t===t));['home','pay','ledger','events','keys'].forEach(x=>$('t-'+x).classList.toggle('hide',x!==t));({home:loadHome,pay:loadPay,ledger:loadLedger,events:loadEvents,keys:loadKeys})[t]();}
async function boot(){
  $('loading').classList.add('hide');
  try{me=await api('/me');}catch(x){if(x.status!==401)fatal(x.message);$('authv').classList.remove('hide');$('app').classList.add('hide');$('who').textContent='';return;}
  $('authv').classList.add('hide');$('app').classList.remove('hide');
  $('who').innerHTML=esc(me.business_name)+' · <a href="#" id="lo">Log out</a>';$('lo').onclick=async e=>{e.preventDefault();await api('/logout',{method:'POST'});location.reload();};
  $('feep').textContent=me.fee_percent;$('setd').textContent=me.settle_days;show('home');
}
async function loadHome(){
  const {balances}=await api('/balance');
  $('stats').innerHTML=balances.map(b=>'<div class="card stat"><div class="k">Available · '+b.currency+'</div><div class="v">'+money(b.available,b.currency)+'</div><div class="s">ready to pay out</div></div><div class="card stat"><div class="k">Pending · '+b.currency+'</div><div class="v">'+money(b.pending,b.currency)+'</div><div class="s">'+b.successful_payments+' payments · fees '+money(b.fees_paid,b.currency)+'</div></div>').join('');
}
$('lf').onsubmit=async e=>{e.preventDefault();$('le').textContent='';$('lb').disabled=true;
  try{const p=await api('/payments',{method:'POST',body:JSON.stringify({amount:$('la').value,currency:$('lc').value,description:$('ld').value})});
    $('lurl').href=p.checkout_url;$('lout').classList.remove('hide');$('lcopy').onclick=()=>{navigator.clipboard?.writeText(p.checkout_url);$('lcopy').textContent='Copied';};
  }catch(x){$('le').textContent=x.message;}finally{$('lb').disabled=false;}};
async function loadPay(){
  const {payments}=await api('/payments');
  $('pl').innerHTML=payments.length?payments.map(p=>'<tr><td>'+when(p.created_at)+'</td><td>'+esc(p.description||'—')+'<div class="small muted mono">'+p.id+'</div></td><td>'+(p.card?esc(p.card.brand)+' ·'+esc(p.card.last4):'—')+'</td><td><span class="chip '+p.status+'">'+p.status.replace(/_/g,' ')+'</span>'+(p.decline_message?'<div class="small muted">'+esc(p.decline_message)+'</div>':'')+(p.refunded?'<div class="small muted">refunded '+money(p.refunded,p.currency)+'</div>':'')+'</td><td class="num">'+money(p.amount,p.currency)+'</td><td class="num">'+(p.fee!=null?money(p.fee,p.currency):'—')+'</td><td>'+(p.status==='succeeded'||p.status==='partially_refunded'?'<button class="ghost small" style="padding:.3rem .6rem" data-r="'+p.id+'">Refund</button>':p.checkout_url?'<a href="'+esc(p.checkout_url)+'" target="_blank" rel="noopener" class="small">checkout ↗</a>':'')+'</td></tr>').join(''):'<tr><td colspan="7" class="muted">No payments yet. Create a payment link on the Overview tab.</td></tr>';
  document.querySelectorAll('[data-r]').forEach(b=>b.onclick=async()=>{if(!confirm('Refund the rest of this payment? (Test mode)'))return;b.disabled=true;try{await api('/payments/'+b.dataset.r+'/refund',{method:'POST',body:'{}'});loadPay();}catch(x){alert(x.message);b.disabled=false;}});
}
async function loadLedger(){
  const r=await api('/ledger');
  $('lbal').innerHTML=(r.balanced?'✅ <b>Ledger balances:</b> all '+r.rows+' entries add up to zero.':'⚠️ Ledger does not balance.')+' <span class="muted">Each payment writes matching rows: money taken from the buyer’s card = the seller’s share + our fee.</span>';
  $('ll').innerHTML=r.entries.length?r.entries.map(x=>'<tr><td>'+when(x.created_at)+'</td><td>'+x.kind+'</td><td class="mono">'+x.account+'</td><td class="mono small">'+(x.payment_id||'')+'</td><td class="num '+(x.amount<0?'neg':'')+'">'+money(x.amount,x.currency)+'</td><td class="small">'+(x.account==='merchant_balance'?when(x.available_at):'')+'</td></tr>').join(''):'<tr><td colspan="6" class="muted">No entries yet.</td></tr>';
}
async function loadEvents(){
  const {events}=await api('/events');
  $('el').innerHTML=events.map(e=>'<tr><td>'+when(e.created_at)+'</td><td class="mono">'+e.type+'</td><td class="mono small">'+(e.payment_id||'')+'</td><td class="small muted mono">'+esc(e.data?JSON.stringify(e.data):'')+'</td></tr>').join('');
}
function loadKeys(){
  $('pk').textContent=me.publishable_key;$('sk').textContent=freshKey||me.secret_key_hint;
  $('curl').textContent='curl '+location.origin+B+'/v1/payments \\\\\\n  -H "Authorization: Bearer '+(freshKey||'YOUR_SECRET_KEY')+'" \\\\\\n  -H "Content-Type: application/json" \\\\\\n  -d \\'{"amount": 2500, "currency": "LKR", "description": "Order #1001"}\\'';
}
$('roll').onclick=async()=>{if(!confirm('Make a new secret key? The old one stops working.'))return;const r=await api('/keys/roll',{method:'POST'});freshKey=r.keys.secret_key;me.publishable_key=r.keys.publishable_key;loadKeys();};
boot();
</script></body></html>`;
}
