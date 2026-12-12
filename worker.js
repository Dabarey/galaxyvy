import { handleSandbox } from "./sandbox.js";
// src/lib.js
var HttpError = class extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
};
var bad = (msg, code) => new HttpError(400, msg, code);
var unauthorized = (msg = "Please sign in") => new HttpError(401, msg, "unauthorized");
var forbidden = (msg = "Not allowed") => new HttpError(403, msg, "forbidden");
var notFound = (msg = "Not found") => new HttpError(404, msg, "not_found");
function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers }
  });
}
async function readJson(request, maxBytes = 64 * 1024) {
  const text = await request.text();
  if (text.length > maxBytes) throw bad("Request too large");
  if (!text) return {};
  try {
    const v = JSON.parse(text);
    if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error();
    return v;
  } catch {
    throw bad("Invalid JSON");
  }
}
var nowIso = () => (/* @__PURE__ */ new Date()).toISOString();
var newId = () => crypto.randomUUID();
var enc = new TextEncoder();
function randomToken(bytes = 32) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return b64url(a);
}
function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function unb64(str2) {
  return Uint8Array.from(atob(str2), (c) => c.charCodeAt(0));
}
var hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
async function sha256Hex(text) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}
async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(text)));
}
function safeEqual(a, b) {
  a = String(a);
  b = String(b);
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
var PBKDF2_ITER = 1e5;
async function hashPassword(password) {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const bits = await pbkdf2(password, salt, PBKDF2_ITER);
  return `pbkdf2$${PBKDF2_ITER}$${b64(salt)}$${b64(bits)}`;
}
async function verifyPassword(password, stored) {
  if (!stored || !stored.startsWith("pbkdf2$")) return false;
  const [, iter, saltB64, hashB64] = stored.split("$");
  const bits = await pbkdf2(password, unb64(saltB64), parseInt(iter, 10));
  return safeEqual(b64(bits), hashB64);
}
async function pbkdf2(password, salt, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256));
}
var CURRENCIES = ["USD", "EUR", "GBP", "AUD", "CAD", "SGD", "JPY", "MXN", "HKD", "LKR", "INR", "AED", "NZD", "ZAR", "PHP", "MYR", "THB", "CHF", "SEK", "NOK", "DKK", "PLN"];
// Roughly how many units make one US dollar, so minimums and limits mean about the same everywhere
// (e.g. the $3 minimum is Rs 900 in LKR). Currencies left out count as 1:1, as they always have.
var CUR_SCALE = { JPY: 100, LKR: 300, INR: 80, AED: 4, NZD: 2, ZAR: 20, PHP: 60, MYR: 5, THB: 35, SEK: 10, NOK: 10, DKK: 7, PLN: 4 };
var curScale = (c) => CUR_SCALE[c] || 1;
var ZERO_DECIMAL = ["JPY"];
var isZeroDecimal = (c) => ZERO_DECIMAL.includes(c);
var minorFactor = (c) => isZeroDecimal(c) ? 1 : 100;
function toMinor(amount, currency) {
  const n = Number(amount);
  if (!Number.isFinite(n)) throw bad("Invalid amount");
  return Math.round(n * minorFactor(currency));
}
var toMajor = (minor, currency) => Number(minor) / minorFactor(currency);
function majorString(minor, currency) {
  return isZeroDecimal(currency) ? String(minor) : (minor / 100).toFixed(2);
}
function cleanCurrency(c) {
  const cur = String(c || "USD").toUpperCase();
  if (!CURRENCIES.includes(cur)) throw bad("Unsupported currency");
  return cur;
}
function str(v, { max = 200, required = false, field = "Field" } = {}) {
  const s = typeof v === "string" ? v.trim() : v == null ? "" : String(v).trim();
  if (required && !s) throw bad(`${field} is required`);
  if (s.length > max) throw bad(`${field} is too long (max ${max} characters)`);
  return s;
}
function emailOf(v) {
  const e = str(v, { max: 254, required: true, field: "Email" }).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) throw bad("Enter a valid email address");
  return e;
}
function safeWebhookUrl(raw) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw bad("Enter a valid URL");
  }
  if (u.protocol !== "https:") throw bad("Webhook URL must start with https://");
  if (u.username || u.password) throw bad("Webhook URL must not contain a username or password");
  const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const privateHost = h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || /^(127\.|10\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h) || /^\d+$/.test(h) || h === "::1" || /^f[cd][0-9a-f]{2}:/.test(h) || /^fe80:/.test(h) || h.startsWith("::ffff:");
  if (privateHost) throw bad("Webhook URL must point to a public server");
  if (raw.length > 500) throw bad("Webhook URL is too long");
  return u.toString();
}
async function rateLimit(env, key, limit, windowMs) {
  const now = Date.now();
  const row = await env.DB.prepare(
    `INSERT INTO rate_limits (key, count, window_start) VALUES (?1, 1, ?2)
     ON CONFLICT(key) DO UPDATE SET
       count = CASE WHEN rate_limits.window_start < ?3 THEN 1 ELSE rate_limits.count + 1 END,
       window_start = CASE WHEN rate_limits.window_start < ?3 THEN ?2 ELSE rate_limits.window_start END
     RETURNING count`
  ).bind(key, now, now - windowMs).first();
  if (row && row.count > limit) throw new HttpError(429, "Too many attempts. Please wait a few minutes and try again.", "rate_limited");
}
var clientIp = (request) => request.headers.get("CF-Connecting-IP") || "local";
async function audit(env, actorId, action, target, details) {
  await env.DB.prepare("INSERT INTO audit_log (id, actor_id, action, target, details) VALUES (?,?,?,?,?)").bind(newId(), actorId || null, action, target || null, details ? JSON.stringify(details) : null).run();
}
var holdDays = (env) => parseFloat(env.HOLD_DAYS || "7");
function holdDaysFor(env, u) {
  if (!u) return holdDays(env);
  if (u.hold_days != null) return u.hold_days;
  const ageDays = (Date.now() - new Date(u.created_at).getTime()) / 864e5;
  return ageDays < parseFloat(env.NEW_ACCOUNT_DAYS || "30") ? parseFloat(env.NEW_ACCOUNT_HOLD_DAYS || "14") : holdDays(env);
}
async function availableAtFor(env, userId) {
  const u = await env.DB.prepare("SELECT hold_days, created_at FROM users WHERE id = ?").bind(userId).first();
  const days = holdDaysFor(env, u);
  return days > 0 ? new Date(Date.now() + days * 864e5).toISOString() : null;
}
var MEDIA_KEY_RE = /^(p|a)\/[0-9a-f-]{36}\.(jpg|png|webp)$/;
var mediaUrl = (key) => key && MEDIA_KEY_RE.test(key) ? `/api/media/${key}` : null;
var POST_KEY_RE = /^l\/[0-9a-f-]{36}\.(jpg|png|webp)$/;
// Short post videos (6 seconds max). Served only through /api/posts/<id>/video, which checks subscriber access.
var VIDEO_KEY_RE = /^v\/[0-9a-f-]{36}\.(mp4|mov)$/;
var MAX_VIDEO_BYTES = 20 * 1024 * 1024;
var MAX_VIDEO_SECONDS = 6;
var VIDEO_TYPES = { mp4: "video/mp4", mov: "video/quicktime" };
var SHIP_FIELDS = { name: 120, phone: 40, line1: 200, line2: 200, city: 100, region: 100, postal: 30, country: 80, country_code: 2 };
function cleanShipping(raw) {
  if (!raw || typeof raw !== "object") throw bad("Enter your delivery address", "shipping_required");
  const out = {};
  for (const [k, max] of Object.entries(SHIP_FIELDS)) {
    const v = typeof raw[k] === "string" ? raw[k].trim() : "";
    if (v.length > max) throw bad(`Address ${k} is too long`);
    if (v) out[k] = v;
  }
  for (const [k, label] of [["name", "name"], ["phone", "phone number"], ["line1", "street address"], ["city", "city"], ["country", "country"]]) {
    if (!out[k]) throw bad(`Enter your ${label} for delivery`, "shipping_required");
  }
  return out;
}
var shippingText = (s) => s ? [s.name, s.phone, s.line1, s.line2, [s.city, s.region, s.postal].filter(Boolean).join(", "), s.country].filter(Boolean).join("\n") : "";
var minPaymentMinor = (env, currency) => toMinor(parseFloat(env.MIN_PAYMENT || "3") * curScale(currency), currency);
var maxPaymentMinor = (env, currency) => toMinor(parseFloat(env.MAX_PAYMENT || "10000") * curScale(currency), currency);

// src/human.js
var COOKIE = "vy_human";
var PASS_SECONDS = 30 * 60;
var enabled = (env) => !!(env.TURNSTILE_SECRET_KEY && env.TURNSTILE_SITE_KEY);
var signingKey = (env) => `human-pass:${env.TURNSTILE_SECRET_KEY}`;
function readCookie(request, name) {
  for (const part of (request.headers.get("Cookie") || "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}
async function verifyHuman(env, request) {
  const b = await readJson(request);
  if (!enabled(env)) return json({ ok: true, expires_in: PASS_SECONDS });
  await rateLimit(env, `human:${clientIp(request)}`, 60, 6e5);
  const token = typeof b.token === "string" ? b.token.slice(0, 4096) : "";
  if (!token) throw new HttpError(400, "Security check missing. Please try again.", "human_check");
  const res = await fetch(env.TURNSTILE_VERIFY_URL || "https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ secret: env.TURNSTILE_SECRET_KEY, response: token, remoteip: clientIp(request) })
  });
  const d = await res.json().catch(() => ({}));
  if (!d.success) throw new HttpError(403, "Security check failed. Please try again.", "human_check");
  const exp = Math.floor(Date.now() / 1e3) + PASS_SECONDS;
  const sig = await hmacHex(signingKey(env), String(exp));
  return json({ ok: true, expires_in: PASS_SECONDS }, 200, {
    "Set-Cookie": `${COOKIE}=${exp}.${sig}; Path=/api; HttpOnly; Secure; SameSite=Lax; Max-Age=${PASS_SECONDS}`
  });
}
async function requireHuman(env, request) {
  if (!enabled(env)) return;
  const [exp, sig] = (readCookie(request, COOKIE) || "").split(".");
  const ok = exp && sig && parseInt(exp, 10) > Date.now() / 1e3 && safeEqual(sig, await hmacHex(signingKey(env), exp));
  if (!ok) throw new HttpError(403, "Please complete the security check.", "human_check");
}

// src/email.js
var escHtml = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
async function sendEmail(env, { to, subject, text, html }) {
  if (!env.RESEND_API_KEY) {
    if (env.DEV === "true") console.log(`[email to ${to}] ${subject}
${text}`);
    else console.warn("Email not sent (RESEND_API_KEY not set):", subject);
    return false;
  }
  try {
    const res = await fetch(env.RESEND_API_URL || "https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({ from: env.EMAIL_FROM || "GalaxyVy <noreply@example.com>", to: [to], subject, text, html, ...env.EMAIL_REPLY_TO ? { reply_to: env.EMAIL_REPLY_TO } : {} })
    });
    const errText = res.ok ? null : (await res.text()).slice(0, 300);
    if (!res.ok) console.error("Resend error", res.status, errText);
    await logEmail(env, to, subject, res.ok, res.status, errText);
    return res.ok;
  } catch (e) {
    console.error("Email failed", e);
    await logEmail(env, to, subject, false, 0, String(e?.message || e).slice(0, 300));
    return false;
  }
}
var maskEmail = (e) => String(e || "").replace(/^(.{0,2})[^@]*@/, "$1***@");
async function logEmail(env, to, subject, ok, status, error) {
  try {
    await env.DB.prepare("INSERT INTO email_log (to_masked, subject, ok, status, error) VALUES (?,?,?,?,?)").bind(maskEmail(to), String(subject || "").slice(0, 150), ok ? 1 : 0, status || null, error).run();
  } catch {}
}
function linkEmail(env, to, subject, intro, buttonText, url) {
  return sendEmail(env, {
    to,
    subject,
    text: `${intro}

${url}

If you didn't ask for this, you can ignore this email.`,
    html: `<div style="font-family:system-ui,sans-serif;max-width:480px">
      <p>${escHtml(intro)}</p>
      <p><a href="${escHtml(url)}" style="display:inline-block;background:#2563eb;color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none">${escHtml(buttonText)}</a></p>
      <p style="color:#666;font-size:13px">If you didn't ask for this, you can ignore this email.</p></div>`
  });
}
function notifyAdmin(env, subject, lines) {
  const to = (env.ADMIN_EMAILS || "").split(",").map((s) => s.trim()).filter(Boolean)[0];
  if (!to) return Promise.resolve(false);
  const text = lines.join("\n");
  return sendEmail(env, { to, subject, text, html: `<pre style="font-family:system-ui,sans-serif">${escHtml(text)}</pre>` });
}
async function alert(env, subject, lines) {
  const jobs = [notifyAdmin(env, `\u26A0\uFE0F GalaxyVy: ${subject}`, lines)];
  if (env.ALERT_WEBHOOK_URL) {
    const text = `*${subject}*
${lines.join("\n")}`;
    jobs.push(fetch(env.ALERT_WEBHOOK_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, content: text.slice(0, 1900) })
      // "text" for Slack, "content" for Discord
    }).catch((e) => console.error("Alert webhook failed", e)));
  }
  await Promise.all(jobs);
}
var money = (minor, currency) => {
  const zero = currency === "JPY";
  const v = zero ? minor : minor / 100;
  try {
    return new Intl.NumberFormat("en-US", { style: "currency", currency }).format(v);
  } catch {
    return `${v.toFixed(zero ? 0 : 2)} ${currency}`;
  }
};
function payerReceiptEmail(env, { to, business, description, grossMinor, currency, txnId, method, cancelUrl: cancelUrl2, shipping, downloadUrl }) {
  const lines = [
    `Thanks for your payment to ${business}.`,
    "",
    `Amount: ${money(grossMinor, currency)}`,
    `For: ${description || "\u2014"}`,
    `Paid with: ${method}`,
    `Reference: ${txnId}`,
    `Date: ${(/* @__PURE__ */ new Date()).toUTCString()}`
  ];
  if (cancelUrl2) lines.push("", `This is a recurring subscription. To cancel it, open: ${cancelUrl2}`, "", `To see ${business}'s subscriber-only posts, log in to GalaxyVy (or create a free account) with this email address: ${to}`);
  if (downloadUrl) lines.push("", `Your download: ${downloadUrl}`, "(Keep this email \u2014 the link is yours.)");
  if (shipping) lines.push("", "Delivering to:", shippingText(shipping), "", `${business} will email you a tracking number when it ships.`);
  const ordersUrl = `${(env.APP_URL || "https://galaxyvy.com").replace(/\/$/, "")}/`;
  lines.push("", `All your orders in one place: create a free GalaxyVy account (or sign in) with this email and open My orders. ${ordersUrl}`);
  const text = lines.join("\n");
  const html = `<div style="font-family:system-ui,sans-serif;max-width:480px;line-height:1.55">
    <h2 style="margin:0 0 8px">Payment received \u2713</h2>
    <p>Thanks for your payment to <strong>${escHtml(business)}</strong>.</p>
    <table style="border-collapse:collapse;font-size:14px">
      <tr><td style="padding:3px 12px 3px 0;color:#666">Amount</td><td><strong>${escHtml(money(grossMinor, currency))}</strong></td></tr>
      <tr><td style="padding:3px 12px 3px 0;color:#666">For</td><td>${escHtml(description || "\u2014")}</td></tr>
      <tr><td style="padding:3px 12px 3px 0;color:#666">Paid with</td><td>${escHtml(method)}</td></tr>
      <tr><td style="padding:3px 12px 3px 0;color:#666">Reference</td><td style="font-family:monospace;font-size:12px">${escHtml(txnId)}</td></tr>
    </table>
    ${downloadUrl ? `<p style="margin:16px 0"><a href="${escHtml(downloadUrl)}" style="display:inline-block;background:#2563eb;color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:700">\u2B07 Download your file</a></p><p style="font-size:12px;color:#777">Keep this email \u2014 the link is yours.</p>` : ""}
    ${shipping ? `<p style="font-size:14px"><strong>Delivering to:</strong><br>${escHtml(shippingText(shipping)).replace(/\n/g, "<br>")}</p><p style="font-size:13px;color:#555">${escHtml(business)} will email you a tracking number when it ships.</p>` : ""}
    ${cancelUrl2 ? `<p style="font-size:13px;color:#555">This is a recurring subscription. <a href="${escHtml(cancelUrl2)}">Cancel it here</a> any time.</p><p style="font-size:13px;color:#555">⭐ To see ${escHtml(business)}’s subscriber-only posts, log in to GalaxyVy (or create a free account) with <strong>${escHtml(to)}</strong>.</p>` : ""}
    <p style="font-size:12px;color:#777;margin-top:18px">See all your orders, downloads and tracking in one place: <a href="${escHtml(ordersUrl)}">sign in to GalaxyVy</a> with this email and open <b>My orders</b>.</p>
  </div>`;
  return sendEmail(env, { to, subject: `Receipt: ${money(grossMinor, currency)} to ${business}`, text, html });
}
function saleAlertEmail(env, { to, description, grossMinor, netMinor, currency, availableAt, viaStripe, payerName, payerEmail, payerNote, appUrl: appUrl2, shipping, dropship }) {
  const when = availableAt ? new Date(availableAt).toDateString() : "now";
  const lines = [
    `You received ${money(grossMinor, currency)} for ${description || "a payment"}${payerName ? ` from ${payerName}` : ""}${payerEmail ? ` (${payerEmail})` : ""}.`,
    ...payerNote ? [`Their message: "${payerNote}"`] : [],
    ...dropship ? ["\u{1F69A} Dropship order: it is sent to CJdropshipping automatically and paid from your CJ wallet.", "Your earnings are released after CJ gives a tracking number (then the normal hold applies)."]
      : shipping ? ["\u{1F4E6} Ship to:", ...shippingText(shipping).split("\n"), "Mark it shipped in Payments \u2192 Transactions once you send it."] : [],
    dropship ? "See the order in Dashboard \u2192 Dropship." : viaStripe ? "Your earnings go to your Stripe account. See the details in your dashboard." : "See your earnings and when you can withdraw them in your dashboard.",
    "",
    `Dashboard: ${appUrl2}`,
    "You can turn these emails off in Account settings."
  ];
  return sendEmail(env, {
    to,
    subject: `\u{1F4B0} You got paid ${money(grossMinor, currency)}`,
    text: lines.join("\n"),
    html: `<div style="font-family:system-ui,sans-serif;max-width:480px;line-height:1.55"><p>${lines.slice(0, lines.indexOf("")).map(escHtml).join("<br>")}</p>
      <p><a href="${escHtml(appUrl2)}">Open your dashboard</a></p><p style="font-size:12px;color:#777">You can turn these emails off in Account settings.</p></div>`
  });
}
// Universal tracker (works for most couriers worldwide, free): the buyer taps once instead of finding the courier's site
var trackingUrl = (tracking) => `https://t.17track.net/en#nums=${encodeURIComponent(String(tracking).trim())}`;
// Local couriers the universal tracker does not cover: send the buyer to the courier's own site with what to type there
var LOCAL_COURIERS = [
  { re: /koombiyo/i, name: "Koombiyo", site: "https://koombiyodelivery.lk", howto: (n) => `On Koombiyo's website, enter waybill ${n} and the phone number you gave at checkout.` }
];
function trackingFor(carrier, tracking, link) {
  if (link) return { url: link, label: "Track your parcel", note: null };
  if (!tracking) return null;
  const local = carrier && LOCAL_COURIERS.find((c) => c.re.test(carrier));
  if (local) return { url: local.site, label: `Track on ${local.name}`, note: local.howto(tracking) };
  return { url: trackingUrl(tracking), label: "Track your parcel", note: carrier ? `If tracking doesn't show yet, check ${carrier}'s website with this number.` : null };
}
function shippedEmail(env, { to, business, description, carrier, tracking, trackingLink, shipping }) {
  const tr = trackingFor(carrier, tracking, trackingLink);
  const track = tr && tr.url;
  const lines = [
    `Good news \u2014 ${business} has shipped your order${description ? ` (${description})` : ""}.`,
    "",
    ...carrier ? [`Courier: ${carrier}`] : [],
    ...tracking ? [`Tracking number: ${tracking}`] : [],
    ...tr ? [`${tr.label}: ${track}`, ...tr.note ? [tr.note] : []] : [],
    ...shipping ? ["", "Delivering to:", shippingText(shipping)] : []
  ];
  const info = lines.filter((l) => !(tr && (l.startsWith(tr.label + ":") || l === tr.note)));
  return sendEmail(env, {
    to,
    subject: `\u{1F4E6} Your order from ${business} has shipped`,
    text: lines.join("\n"),
    html: `<div style="font-family:system-ui,sans-serif;max-width:480px;line-height:1.55">${info.map((l) => l ? escHtml(l).replace(/\n/g, "<br>") : "").join("<br>")}${track ? `<p style="margin:16px 0"><a href="${escHtml(track)}" style="display:inline-block;background:#2563eb;color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:700">\u{1F4CD} ${escHtml(tr.label)}</a></p>${tr.note ? `<p style="font-size:14px">${escHtml(tr.note)}</p>` : ""}<p style="font-size:12px;color:#777">Tracking can take a day to show after the courier collects the parcel.</p>` : ""}</div>`
  });
}

// Seller's sales per day (in the seller's own time zone) and best sellers, for the dashboard chart
async function salesStats(env, request) {
  const u = await requireUser(env, request);
  const q = new URL(request.url).searchParams;
  const days = Math.min(Math.max(parseInt(q.get("days") || "30", 10) || 30, 7), 90);
  const tz = Math.min(Math.max(parseInt(q.get("tz") || "0", 10) || 0, -840), 840);
  const shift = `${-tz} minutes`;
  const since = new Date(Date.now() - (days + 1) * 864e5).toISOString();
  const { results: daily } = await env.DB.prepare(
    `SELECT date(created_at, ?2) AS day, currency, SUM(gross_minor - refunded_minor) AS net, COUNT(*) AS n
     FROM transactions WHERE owner_id = ?1 AND created_at >= ?3 AND status != 'failed' GROUP BY day, currency`
  ).bind(u.id, shift, since).all();
  const { results: top } = await env.DB.prepare(
    `SELECT t.item_id, COALESCE(i.name, t.description) AS name, t.currency, SUM(t.gross_minor - t.refunded_minor) AS net, COUNT(*) AS n
     FROM transactions t LEFT JOIN items i ON i.id = t.item_id
     WHERE t.owner_id = ?1 AND t.created_at >= ?2 AND t.status != 'failed' GROUP BY t.item_id, t.currency ORDER BY net DESC LIMIT 10`
  ).bind(u.id, since).all();
  return json({
    days,
    daily: daily.map((r) => ({ day: r.day, currency: r.currency, amount: toMajor(r.net, r.currency), orders: r.n })),
    top: top.map((r) => ({ item_id: r.item_id, name: r.name || "Payment", currency: r.currency, amount: toMajor(r.net, r.currency), orders: r.n }))
  });
}
// Buyer's own purchases: everything paid with their (confirmed) account email, newest first
async function myOrders(env, request) {
  const u = await requireUser(env, request);
  if (!u.email_verified) return json({ needs_verify: true, orders: [], subscriptions: [] });
  const base = appUrl(env, request);
  const { results: tx } = await env.DB.prepare(
    `SELECT t.*, i.name AS item_name, i.type AS i_type, COALESCE(o.business_name, o.full_name) AS seller, o.username AS seller_username
     FROM transactions t LEFT JOIN items i ON i.id = t.item_id LEFT JOIN users o ON o.id = t.owner_id
     WHERE t.payer_email = ? COLLATE NOCASE AND t.subscription_id IS NULL ORDER BY t.created_at DESC LIMIT 200`
  ).bind(u.email).all();
  const { results: subs } = await env.DB.prepare(
    `SELECT s.*, i.name AS item_name, COALESCE(o.business_name, o.full_name) AS seller, o.username AS seller_username
     FROM subscriptions s LEFT JOIN items i ON i.id = s.item_id LEFT JOIN users o ON o.id = s.owner_id
     WHERE (s.payer_user_id = ? OR s.payer_email = ? COLLATE NOCASE) AND s.status != 'pending' ORDER BY s.created_at DESC LIMIT 100`
  ).bind(u.id, u.email).all();
  return json({
    orders: tx.map((t) => {
      const tr = t.ship_status === "shipped" ? trackingFor(t.ship_carrier, t.ship_tracking, null) : null;
      return {
        id: t.id,
        created_at: t.created_at,
        item: t.item_name || t.description,
        seller: t.seller || "Seller",
        seller_username: t.seller_username || null,
        amount: toMajor(t.gross_minor, t.currency),
        currency: t.currency,
        status: t.status,
        refunded_amount: toMajor(t.refunded_minor || 0, t.currency),
        ship_status: t.ship_status,
        ship_carrier: t.ship_carrier,
        ship_tracking: t.ship_tracking,
        tracking_url: tr ? tr.url : null,
        tracking_label: tr ? tr.label : null,
        tracking_note: tr ? tr.note : null,
        download_url: t.download_token && t.status !== "refunded" ? `${base}/api/download/${t.download_token}` : null
      };
    }),
    subscriptions: subs.map((r) => ({
      id: r.id,
      item: r.item_name || "Subscription",
      seller: r.seller || "Seller",
      seller_username: r.seller_username || null,
      amount: toMajor(r.amount_minor, r.currency),
      currency: r.currency,
      cycle: r.cycle,
      status: r.status,
      created_at: r.created_at,
      cancel_url: r.cancel_token && (r.status === "active" || r.status === "past_due") ? cancelUrl(env, r) : null
    }))
  });
}

// src/auth.js
var SESSION_COOKIE = "vy_session";
var SESSION_DAYS = 30;
var OAUTH_COOKIE = "vy_oauth";
var appUrl = (env, request) => (env.APP_URL || new URL(request.url).origin).replace(/\/$/, "");
function cookie(name, value, { maxAge, path = "/" } = {}) {
  return `${name}=${value}; Path=${path}; HttpOnly; Secure; SameSite=Lax${maxAge != null ? `; Max-Age=${maxAge}` : ""}`;
}
function readCookie2(request, name) {
  const raw = request.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}
function isAdmin(env, user) {
  if (!user || !user.email_verified) return false;
  if (user.is_admin) return true;
  const list = (env.ADMIN_EMAILS || "").toLowerCase().split(",").map((s) => s.trim()).filter(Boolean);
  return list.includes(String(user.email).toLowerCase());
}
function selfView(env, u) {
  return {
    id: u.id,
    email: u.email,
    email_verified: !!u.email_verified,
    full_name: u.full_name,
    business_name: u.business_name,
    bio: u.bio,
    avatar: u.avatar,
    avatar_url: mediaUrl(u.avatar_key),
    username: u.username || null,
    ref_code: u.ref_code,
    has_referrer: !!u.referrer_id,
    created_at: u.created_at,
    is_admin: isAdmin(env, u),
    has_password: !!u.password_hash,
    has_google: !!u.google_sub,
    dropship: dropshipOn(env),
    cj_connected: !!u.cj_key_enc,
    notify_sales: u.notify_sales == null ? true : !!u.notify_sales,
    kyc: kycView(u),
    kyc_required: kycRequired(env),
    connect: connectView(env, u)
  };
}
async function createSession(env, userId) {
  const token = randomToken(32);
  await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?,?,?)").bind(await sha256Hex(token), userId, Date.now() + SESSION_DAYS * 864e5).run();
  return cookie(SESSION_COOKIE, token, { maxAge: SESSION_DAYS * 86400 });
}
var clearSessionCookie = () => cookie(SESSION_COOKIE, "", { maxAge: 0 });
async function getSessionUser(env, request) {
  const token = readCookie2(request, SESSION_COOKIE);
  if (!token) return null;
  const row = await env.DB.prepare(
    `SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ? AND u.suspended = 0 AND u.deleted_at IS NULL`
  ).bind(await sha256Hex(token), Date.now()).first();
  return row || null;
}
async function requireUser(env, request) {
  const u = await getSessionUser(env, request);
  if (!u) throw unauthorized();
  return u;
}
async function requireAdmin(env, request) {
  const u = await requireUser(env, request);
  if (!isAdmin(env, u)) throw forbidden("Admin only");
  return u;
}
async function genRefCode(env) {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  for (let i = 0; i < 10; i++) {
    const a = new Uint8Array(6);
    crypto.getRandomValues(a);
    const code = [...a].map((b) => alphabet[b % alphabet.length]).join("");
    const taken = await env.DB.prepare("SELECT 1 FROM users WHERE ref_code = ?").bind(code).first();
    if (!taken) return code;
  }
  throw new HttpError(500, "Could not create account, please try again");
}
// The same inbox written differently: Gmail ignores dots and anything after "+"; most providers ignore "+tags"
function baseEmail(e) {
  let [local, domain] = String(e || "").toLowerCase().trim().split("@");
  if (!local || !domain) return String(e || "").toLowerCase();
  if (domain === "googlemail.com") domain = "gmail.com";
  local = local.split("+")[0];
  if (domain === "gmail.com") local = local.replace(/\./g, "");
  return `${local}@${domain}`;
}
async function referrerIdFor(env, code, newEmail) {
  const c = String(code || "").toUpperCase().trim();
  if (!c || !/^[A-Z0-9]{4,12}$/.test(c)) return null;
  const r = await env.DB.prepare("SELECT id, email FROM users WHERE ref_code = ? AND deleted_at IS NULL").bind(c).first();
  if (!r) return null;
  if (newEmail && baseEmail(r.email) === baseEmail(newEmail)) return null; // own code, another spelling of the same email
  return r.id;
}
// Fingerprints of bank details: lets us spot the same account across users without keeping the number
async function bankPrints(env, d) {
  const key = "galaxyvy-bank-fp:" + (env.STRIPE_WEBHOOK_SECRET || "local");
  const acct = String(d.account || d.iban || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
  const holder = String(d.holder || "").toLowerCase().normalize("NFKD").replace(/[^a-z0-9]/g, "");
  return {
    bank_fp: acct.length >= 4 ? await hmacHex(key, "acct:" + acct) : null,
    holder_fp: holder.length >= 3 ? await hmacHex(key, "name:" + holder) : null
  };
}
// Referrer and the seller they referred cash out to the same bank account: it's one person, so stop the 1% and take back what it paid.
// A matching account holder name alone is only flagged for the admin (names can be shared).
async function checkSelfReferral(env, u, fp) {
  if (!fp.bank_fp && !fp.holder_fp) return null;
  const rows = (await env.DB.prepare(
    `SELECT DISTINCT w.user_id, w.bank_fp = ?1 AS same_bank, w.holder_fp = ?2 AS same_name, x.full_name, x.business_name, x.referrer_id
     FROM withdrawals w JOIN users x ON x.id = w.user_id
     WHERE w.user_id != ?3 AND (w.bank_fp = ?1 OR w.holder_fp = ?2)
       AND (x.id = (SELECT referrer_id FROM users WHERE id = ?3) OR x.referrer_id = ?3)`
  ).bind(fp.bank_fp, fp.holder_fp, u.id).all()).results;
  if (!rows.length) return null;
  const notes = [];
  for (const r of rows) {
    const who = r.business_name || r.full_name || "another account";
    const referred = r.referrer_id === u.id ? r.user_id : u.id; // the seller whose sales paid the 1%
    const referrer = referred === u.id ? r.user_id : u.id;
    if (r.same_bank) {
      await blockReferral(env, referred, referrer, "Same bank account");
      notes.push(`Same bank account as ${who}: referral link removed and referral earnings taken back`);
    } else {
      notes.push(`Same account holder name as ${who} (referral link). Check before paying.`);
    }
  }
  return notes.join(" · ");
}
async function blockReferral(env, referredId, referrerId, why) {
  const now = nowIso();
  const ledger = (await env.DB.prepare(
    `SELECT l.currency, SUM(l.amount_minor) AS amt FROM ledger l JOIN transactions t ON t.id = l.txn_id
     WHERE l.user_id = ? AND t.owner_id = ? AND l.kind IN ('referral','referral_reversal') GROUP BY l.currency`
  ).bind(referrerId, referredId).all()).results;
  // Take-backs first, and only while the link still exists, so two requests at once can't take it back twice
  const stmts = [];
  for (const l of ledger) if (l.amt > 0) stmts.push(env.DB.prepare(
    `INSERT INTO ledger (id, user_id, currency, amount_minor, kind, note) SELECT ?,?,?,?, 'referral_reversal', ?
     WHERE EXISTS (SELECT 1 FROM users WHERE id = ? AND referrer_id = ?)`
  ).bind(newId(), referrerId, l.currency, -l.amt, "Self-referral: referral earnings removed", referredId, referrerId));
  stmts.push(env.DB.prepare("UPDATE users SET referrer_id = NULL, ref_blocked = ? WHERE id = ? AND referrer_id = ?").bind(`${why} (${now.slice(0, 10)})`, referredId, referrerId));
  await env.DB.batch(stmts);
  await notifyAdmin(env, "Self-referral blocked", [`Referred seller: ${referredId}`, `Referrer: ${referrerId}`, `Reason: ${why}`]).catch(() => {});
}
async function issueToken(env, userId, purpose, ttlMs) {
  const token = randomToken(32);
  await env.DB.prepare("INSERT INTO auth_tokens (token_hash, user_id, purpose, expires_at) VALUES (?,?,?,?)").bind(await sha256Hex(token), userId, purpose, Date.now() + ttlMs).run();
  return token;
}
async function consumeToken(env, token, purpose) {
  if (!token || typeof token !== "string" || token.length > 100) return null;
  const row = await env.DB.prepare(
    `UPDATE auth_tokens SET used_at = ? WHERE token_hash = ? AND purpose = ? AND used_at IS NULL AND expires_at > ?
     RETURNING user_id`
  ).bind(nowIso(), await sha256Hex(token), purpose, Date.now()).first();
  return row ? row.user_id : null;
}
async function sendVerification(env, request, user) {
  const token = await issueToken(env, user.id, "verify", 3 * 864e5);
  const url = `${appUrl(env, request)}/api/auth/verify?token=${encodeURIComponent(token)}`;
  await linkEmail(env, user.email, "Confirm your GalaxyVy email", "Confirm your email address to finish setting up GalaxyVy.", "Confirm email", url);
}
async function signup(env, request, ctx) {
  const ip = clientIp(request);
  await rateLimit(env, `signup:${ip}`, 10, 36e5);
  await requireHuman(env, request);
  const b = await readJson(request);
  const full_name = str(b.full_name, { max: 80, required: true, field: "Name" });
  const business_name = str(b.business_name, { max: 80, required: true, field: "Business name" });
  const email = emailOf(b.email);
  const password = String(b.password || "");
  if (password.length < 8) throw bad("Password must be 8+ characters");
  if (password.length > 200) throw bad("Password is too long");
  const exists = await env.DB.prepare("SELECT 1 FROM users WHERE email = ?").bind(email).first();
  if (exists) throw bad("An account with this email already exists. Try signing in instead.", "email_taken");
  const id = newId();
  const user = {
    id,
    email,
    full_name,
    business_name,
    ref_code: await genRefCode(env),
    referrer_id: await referrerIdFor(env, b.ref, email),
    password_hash: await hashPassword(password)
  };
  await env.DB.prepare(
    `INSERT INTO users (id, email, password_hash, full_name, business_name, ref_code, referrer_id)
     VALUES (?,?,?,?,?,?,?)`
  ).bind(id, email, user.password_hash, full_name, business_name, user.ref_code, user.referrer_id).run();
  ctx.waitUntil(sendVerification(env, request, user));
  ctx.waitUntil(notifyAdmin(env, "New GalaxyVy signup", [`Name: ${full_name}`, `Business: ${business_name}`, `Email: ${email}`]));
  const row = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
  return json({ user: selfView(env, row) }, 200, { "Set-Cookie": await createSession(env, id) });
}
async function login(env, request) {
  const b = await readJson(request);
  const email = emailOf(b.email);
  const ip = clientIp(request);
  await requireHuman(env, request);
  await rateLimit(env, `login-ip:${ip}`, 30, 9e5);
  await rateLimit(env, `login-email:${email}`, 10, 9e5);
  const u = await env.DB.prepare("SELECT * FROM users WHERE email = ? AND deleted_at IS NULL").bind(email).first();
  const ok = await verifyPassword(String(b.password || ""), u?.password_hash || "pbkdf2$100000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
  if (!u || !ok) throw bad("Wrong email or password", "bad_credentials");
  if (u.suspended) throw forbidden("This account is suspended. Contact support.");
  return json({ user: selfView(env, u) }, 200, { "Set-Cookie": await createSession(env, u.id) });
}
async function logout(env, request) {
  const token = readCookie2(request, SESSION_COOKIE);
  if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256Hex(token)).run();
  return json({ ok: true }, 200, { "Set-Cookie": cookie(SESSION_COOKIE, "", { maxAge: 0 }) });
}
async function forgot(env, request, ctx) {
  const b = await readJson(request);
  const email = emailOf(b.email);
  await requireHuman(env, request);
  await rateLimit(env, `forgot:${clientIp(request)}`, 10, 36e5);
  await rateLimit(env, `forgot-email:${email}`, 3, 36e5);
  const u = await env.DB.prepare("SELECT id, email FROM users WHERE email = ? AND deleted_at IS NULL AND suspended = 0").bind(email).first();
  if (u) {
    const token = await issueToken(env, u.id, "reset", 36e5);
    const url = `${appUrl(env, request)}/?reset=${encodeURIComponent(token)}`;
    ctx.waitUntil(linkEmail(env, u.email, "Reset your GalaxyVy password", "Someone asked to reset your GalaxyVy password. The link works for 1 hour.", "Choose a new password", url));
  }
  return json({ ok: true });
}
async function resetPassword(env, request) {
  const b = await readJson(request);
  const password = String(b.password || "");
  if (password.length < 8) throw bad("Password must be 8+ characters");
  if (password.length > 200) throw bad("Password is too long");
  const userId = await consumeToken(env, b.token, "reset");
  if (!userId) throw bad("This reset link is invalid or has expired. Request a new one.", "bad_token");
  await env.DB.batch([
    env.DB.prepare("UPDATE users SET password_hash = ?, email_verified = 1 WHERE id = ?").bind(await hashPassword(password), userId),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(userId)
  ]);
  const u = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(userId).first();
  return json({ user: selfView(env, u) }, 200, { "Set-Cookie": await createSession(env, userId) });
}
async function verifyEmail(env, request) {
  const token = new URL(request.url).searchParams.get("token");
  const userId = await consumeToken(env, token, "verify");
  if (userId) await env.DB.prepare("UPDATE users SET email_verified = 1 WHERE id = ?").bind(userId).run();
  return Response.redirect(`${appUrl(env, request)}/?verified=${userId ? "1" : "0"}`, 302);
}
async function resendVerification(env, request, ctx) {
  const u = await requireUser(env, request);
  if (u.email_verified) return json({ ok: true, already: true });
  await rateLimit(env, `verify-resend:${u.id}`, 3, 36e5);
  ctx.waitUntil(sendVerification(env, request, u));
  return json({ ok: true });
}
async function googleStart(env, request) {
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) throw bad("Google sign-in is not set up");
  const url = new URL(request.url);
  const state = randomToken(24);
  const ref = (url.searchParams.get("ref") || "").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 12);
  const auth = new URL(env.GOOGLE_AUTH_URL || "https://accounts.google.com/o/oauth2/v2/auth");
  auth.search = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID,
    redirect_uri: `${appUrl(env, request)}/api/auth/google/callback`,
    response_type: "code",
    scope: "openid email profile",
    state,
    prompt: "select_account"
  }).toString();
  return new Response(null, {
    status: 302,
    headers: { Location: auth.toString(), "Set-Cookie": cookie(OAUTH_COOKIE, `${state}.${ref}`, { maxAge: 600, path: "/api/auth/google" }) }
  });
}
async function googleCallback(env, request, ctx) {
  const base2 = appUrl(env, request);
  const fail = (reason) => new Response(null, {
    status: 302,
    headers: { Location: `${base2}/?login_error=${encodeURIComponent(reason)}`, "Set-Cookie": cookie(OAUTH_COOKIE, "", { maxAge: 0, path: "/api/auth/google" }) }
  });
  const url = new URL(request.url);
  const [state, ref] = (readCookie2(request, OAUTH_COOKIE) || "").split(".");
  if (!state || state !== url.searchParams.get("state") || !url.searchParams.get("code")) return fail("Google sign-in expired. Please try again.");
  const tokRes = await fetch(env.GOOGLE_TOKEN_URL || "https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      code: url.searchParams.get("code"),
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      redirect_uri: `${base2}/api/auth/google/callback`,
      grant_type: "authorization_code"
    })
  });
  if (!tokRes.ok) {
    // Google's reason (e.g. invalid_client = wrong secret), kept for the admin; never includes the secret
    const e = await tokRes.json().catch(() => ({}));
    await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('google_last_error', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
      .bind(`${nowIso()} ${tokRes.status} ${String(e.error || "")} ${String(e.error_description || "").slice(0, 300)} client=${String(env.GOOGLE_CLIENT_ID || "").slice(0, 12)} secret_set=${!!env.GOOGLE_CLIENT_SECRET}`).run().catch(() => {});
    return fail("Google sign-in failed. Please try again.");
  }
  const tok = await tokRes.json();
  const infoRes = await fetch(env.GOOGLE_USERINFO_URL || "https://openidconnect.googleapis.com/v1/userinfo", {
    headers: { Authorization: `Bearer ${tok.access_token}` }
  });
  if (!infoRes.ok) return fail("Google sign-in failed. Please try again.");
  const info = await infoRes.json();
  if (!info.sub || !info.email || info.email_verified !== true) return fail("Your Google email is not verified.");
  const email = String(info.email).toLowerCase();
  let u = await env.DB.prepare("SELECT * FROM users WHERE google_sub = ?").bind(info.sub).first() || await env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();
  if (u && (u.deleted_at || u.suspended)) return fail("This account is suspended. Contact support.");
  if (u && !u.google_sub) {
    const stmts = [env.DB.prepare("UPDATE users SET google_sub = ?, email_verified = 1" + (u.email_verified ? "" : ", password_hash = NULL") + " WHERE id = ?").bind(info.sub, u.id)];
    if (!u.email_verified) stmts.push(env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(u.id));
    await env.DB.batch(stmts);
  } else if (!u) {
    const id = newId();
    const name = String(info.name || "").slice(0, 80);
    await env.DB.prepare(
      `INSERT INTO users (id, email, email_verified, google_sub, full_name, business_name, ref_code, referrer_id)
       VALUES (?,?,1,?,?,?,?,?)`
    ).bind(id, email, info.sub, name, name, await genRefCode(env), await referrerIdFor(env, ref, email)).run();
    u = { id };
    ctx.waitUntil(notifyAdmin(env, "New GalaxyVy signup (Google)", [`Name: ${name}`, `Email: ${email}`]));
  }
  const headers = new Headers({ Location: `${base2}/` });
  headers.append("Set-Cookie", await createSession(env, u.id));
  headers.append("Set-Cookie", cookie(OAUTH_COOKIE, "", { maxAge: 0, path: "/api/auth/google" }));
  return new Response(null, { status: 302, headers });
}

// src/extras.js
var RESERVED = /* @__PURE__ */ new Set([
  "sandbox",
  "api",
  "webhooks",
  "admin",
  "help",
  "faq",
  "login",
  "logout",
  "signup",
  "register",
  "dashboard",
  "settings",
  "account",
  "pay",
  "checkout",
  "support",
  "about",
  "terms",
  "privacy",
  "legal",
  "docs",
  "blog",
  "app",
  "www",
  "mail",
  "static",
  "assets",
  "media",
  "files",
  "download",
  "downloads",
  "index",
  "sitemap",
  "robots",
  "manifest",
  "sw",
  "icons",
  "og",
  "vycheckout",
  "galaxyvy",
  "explore",
  "discover",
  "feed",
  "offline",
  "home",
  "search",
  "new",
  "u",
  "p",
  "me",
  "shop",
  "store",
  "null",
  "undefined",
  "root",
  "system",
  "developers",
  "orders"
]);
var USERNAME_RE = /^[a-z0-9](?:[a-z0-9_]{1,28}[a-z0-9])?$/;
function cleanUsername(raw) {
  const u = String(raw || "").trim().toLowerCase().replace(/^@/, "");
  if (!u) return null;
  if (u.length < 3 || u.length > 30 || !USERNAME_RE.test(u)) throw bad("Profile link: 3\u201330 letters, numbers or _ (not at the start or end)", "bad_username");
  if (RESERVED.has(u)) throw bad("That profile link is reserved. Try another.", "username_taken");
  return u;
}
async function usernameAvailable(env, request) {
  const viewer = await requireUser(env, request);
  const name = new URL(request.url).searchParams.get("u");
  let u;
  try {
    u = cleanUsername(name);
  } catch (e) {
    return json({ available: false, reason: e.message });
  }
  if (!u) return json({ available: false, reason: "Enter a profile link" });
  const row = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(u).first();
  return json({ available: !row || row.id === viewer.id, username: u, reason: row && row.id !== viewer.id ? "Already taken" : null });
}
var MAX_FILE = 25 * 1024 * 1024;
var safeName = (n) => String(n || "download").replace(/[\r\n"\\/]/g, "").replace(/[^\w.\- ()&+,]/g, "_").slice(0, 120) || "download";
async function uploadFile(env, request) {
  const u = await requireUser(env, request);
  if (!env.MEDIA) throw new HttpError(503, "File uploads are not set up yet.", "media_off");
  await rateLimit(env, `files:${u.id}`, 30, 36e5);
  const len = parseInt(request.headers.get("Content-Length") || "0", 10);
  if (len > MAX_FILE) throw bad("That file is too large (max 25 MB).");
  const buf = await request.arrayBuffer();
  if (!buf.byteLength) throw bad("No file received.");
  if (buf.byteLength > MAX_FILE) throw bad("That file is too large (max 25 MB).");
  let name = request.headers.get("X-File-Name") || "download";
  try {
    name = decodeURIComponent(name);
  } catch {
  }
  name = safeName(name);
  const key = `f/${newId()}`;
  await env.MEDIA.put(key, buf, { httpMetadata: { contentType: "application/octet-stream" } });
  await env.DB.prepare("INSERT INTO files (key, user_id, name, content_type, bytes) VALUES (?,?,?,?,?)").bind(key, u.id, name, String(request.headers.get("Content-Type") || "").slice(0, 100) || null, buf.byteLength).run();
  return json({ key, name, bytes: buf.byteLength });
}
async function ownedFile(env, userId, key) {
  if (key === null || key === "" || key === void 0) return null;
  if (typeof key !== "string" || !/^f\/[0-9a-f-]{36}$/.test(key)) throw bad("Invalid file");
  const row = await env.DB.prepare("SELECT key FROM files WHERE key = ? AND user_id = ?").bind(key, userId).first();
  if (!row) throw bad("File not found. Please upload it again.");
  return key;
}
var MAX_DOWNLOADS = 20;
async function download(env, request, token) {
  if (!/^[A-Za-z0-9_-]{30,80}$/.test(String(token))) throw notFound("Download not found");
  const t = await env.DB.prepare(
    `SELECT t.id, t.status, t.downloads, i.file_key FROM transactions t JOIN items i ON i.id = t.item_id WHERE t.download_token = ?`
  ).bind(token).first();
  if (!t || !t.file_key) throw notFound("Download not found");
  if (t.status === "refunded") throw forbidden("This purchase was refunded, so the download is no longer available.");
  if (t.downloads >= MAX_DOWNLOADS) throw forbidden("This download link has been used too many times. Contact the seller for a new copy.");
  const f = await env.DB.prepare("SELECT name FROM files WHERE key = ?").bind(t.file_key).first();
  const obj = env.MEDIA && await mediaGet(env, t.file_key);
  if (!obj || !f) throw notFound("The seller removed this file. Contact them for a copy.");
  if (request.method !== "HEAD") await env.DB.prepare("UPDATE transactions SET downloads = downloads + 1 WHERE id = ?").bind(t.id).run();
  return new Response(request.method === "HEAD" ? null : obj.body, {
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Disposition": `attachment; filename="${safeName(f.name)}"`,
      "Content-Length": String(obj.size),
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; sandbox",
      "Cache-Control": "private, no-store"
    }
  });
}
var newDownloadToken = () => randomToken(32);
var CODE_RE = /^[A-Z0-9]{3,20}$/;
var codeView = (d) => ({
  id: d.id,
  code: d.code,
  percent: d.percent,
  max_uses: d.max_uses,
  uses: d.uses,
  expires_at: d.expires_at,
  active: !!d.active,
  expired: !!(d.expires_at && new Date(d.expires_at) < /* @__PURE__ */ new Date()),
  used_up: d.max_uses != null && d.uses >= d.max_uses
});
async function listCodes(env, request) {
  const u = await requireUser(env, request);
  const { results } = await env.DB.prepare("SELECT * FROM discount_codes WHERE user_id = ? ORDER BY created_at DESC").bind(u.id).all();
  return json({ codes: results.map(codeView) });
}
async function createCode(env, request) {
  const u = await requireUser(env, request);
  await rateLimit(env, `codes:${u.id}`, 50, 36e5);
  const b = await readJson(request);
  const code = String(b.code || "").trim().toUpperCase();
  if (!CODE_RE.test(code)) throw bad("Code: 3\u201320 letters or numbers, no spaces");
  const percent = parseInt(b.percent, 10);
  if (!(percent >= 1 && percent <= 90)) throw bad("Discount must be between 1% and 90%");
  const max_uses = b.max_uses ? parseInt(b.max_uses, 10) : null;
  if (max_uses != null && !(max_uses >= 1 && max_uses <= 1e5)) throw bad("Invalid usage limit");
  const days = b.expires_days ? parseInt(b.expires_days, 10) : 0;
  if (!(days >= 0 && days <= 365)) throw bad("Invalid expiry");
  const expires_at = days ? new Date(Date.now() + days * 864e5).toISOString() : null;
  const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM discount_codes WHERE user_id = ?").bind(u.id).first();
  if (count.n >= 200) throw bad("You have too many codes. Delete some old ones first.");
  const id = newId();
  try {
    await env.DB.prepare("INSERT INTO discount_codes (id, user_id, code, percent, max_uses, expires_at) VALUES (?,?,?,?,?,?)").bind(id, u.id, code, percent, max_uses, expires_at).run();
  } catch (e) {
    if (/UNIQUE/i.test(String(e?.message))) throw bad("You already have a code called " + code);
    throw e;
  }
  return json({ code: codeView(await env.DB.prepare("SELECT * FROM discount_codes WHERE id = ?").bind(id).first()) });
}
async function updateCode(env, request, id) {
  const u = await requireUser(env, request);
  const b = await readJson(request);
  const r = await env.DB.prepare("UPDATE discount_codes SET active = ? WHERE id = ? AND user_id = ?").bind(b.active ? 1 : 0, id, u.id).run();
  if (!r.meta.changes) throw notFound("Code not found");
  return json({ ok: true });
}
async function deleteCode(env, request, id) {
  const u = await requireUser(env, request);
  const r = await env.DB.prepare("DELETE FROM discount_codes WHERE id = ? AND user_id = ?").bind(id, u.id).run();
  if (!r.meta.changes) throw notFound("Code not found");
  return json({ ok: true });
}
async function findCode(env, ownerId, raw) {
  const code = String(raw || "").trim().toUpperCase();
  if (!code) return null;
  const d = CODE_RE.test(code) && await env.DB.prepare("SELECT * FROM discount_codes WHERE user_id = ? AND code = ?").bind(ownerId, code).first();
  if (!d || !d.active) throw bad("That discount code is not valid", "bad_code");
  if (d.expires_at && new Date(d.expires_at) < /* @__PURE__ */ new Date()) throw bad("That discount code has expired", "bad_code");
  if (d.max_uses != null && d.uses >= d.max_uses) throw bad("That discount code has been used up", "bad_code");
  return d;
}
async function checkCode(env, request) {
  const b = await readJson(request);
  await rateLimit(env, `code-check:${request.headers.get("CF-Connecting-IP") || "local"}`, 30, 6e5);
  const item = typeof b.item_id === "string" && await env.DB.prepare(
    "SELECT user_id, type, custom_amount, amount_minor, currency FROM items WHERE id = ? AND deleted_at IS NULL"
  ).bind(b.item_id.slice(0, 64)).first();
  if (!item) throw notFound("Item not found");
  if (item.type === "sub" || item.custom_amount) throw bad("Discount codes can\u2019t be used on this link", "bad_code");
  const d = await findCode(env, item.user_id, b.code);
  if (!d) throw bad("Enter a code", "bad_code");
  return json({ code: d.code, percent: d.percent });
}
async function visibleItem(env, id, viewer) {
  const i = await env.DB.prepare(
    `SELECT i.id, i.user_id, i.fans_only FROM items i JOIN users u ON u.id = i.user_id
     WHERE i.id = ? AND i.type IN ('col','lnk','sub') AND i.deleted_at IS NULL AND u.suspended = 0 AND u.deleted_at IS NULL`
  ).bind(String(id).slice(0, 64)).first();
  if (!i) throw notFound("Post not found");
  if (i.fans_only && !await canSeeItem(env, viewer, i)) throw forbidden("Subscribe to see this post");
  return i;
}
async function like(env, request, itemId, on) {
  const u = await requireUser(env, request);
  await visibleItem(env, itemId, u);
  await rateLimit(env, `like:${u.id}`, 300, 36e5);
  if (on) await env.DB.prepare("INSERT OR IGNORE INTO likes (user_id, item_id) VALUES (?,?)").bind(u.id, itemId).run();
  else await env.DB.prepare("DELETE FROM likes WHERE user_id = ? AND item_id = ?").bind(u.id, itemId).run();
  const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM likes WHERE item_id = ?").bind(itemId).first();
  return json({ liked: on, likes: n.n });
}
var commentView = (c, viewerId, ownerId) => ({
  id: c.id,
  body: c.body,
  created_at: c.created_at,
  user: { id: c.user_id, name: c.business_name || c.full_name || "User", avatar: c.avatar, avatar_url: mediaUrl(c.avatar_key), ref_code: c.ref_code, username: c.username },
  can_delete: !!viewerId && (viewerId === c.user_id || viewerId === ownerId)
});
async function listComments(env, request, itemId) {
  const viewer = await getSessionUser(env, request);
  const item = await visibleItem(env, itemId, viewer);
  const { results } = await env.DB.prepare(
    `SELECT c.*, u.business_name, u.full_name, u.avatar, u.avatar_key, u.ref_code, u.username FROM comments c JOIN users u ON u.id = c.user_id
     WHERE c.item_id = ? AND c.deleted_at IS NULL AND u.suspended = 0 AND u.deleted_at IS NULL ORDER BY c.created_at ASC LIMIT 200`
  ).bind(itemId).all();
  return json({ comments: results.map((c) => commentView(c, viewer?.id, item.user_id)) });
}
async function addComment(env, request, itemId) {
  const u = await requireUser(env, request);
  const item = await visibleItem(env, itemId, u);
  await rateLimit(env, `comment:${u.id}`, 30, 36e5);
  const b = await readJson(request);
  const body = str(b.body, { max: 300, required: true, field: "Comment" });
  checkLinks(body, "comment");
  const id = newId();
  await env.DB.prepare("INSERT INTO comments (id, item_id, user_id, body) VALUES (?,?,?,?)").bind(id, itemId, u.id, body).run();
  const c = await env.DB.prepare(
    `SELECT c.*, u.business_name, u.full_name, u.avatar, u.avatar_key, u.ref_code, u.username FROM comments c JOIN users u ON u.id = c.user_id WHERE c.id = ?`
  ).bind(id).first();
  return json({ comment: commentView(c, u.id, item.user_id) });
}
async function deleteComment(env, request, id) {
  const u = await requireUser(env, request);
  const r = await env.DB.prepare(
    `UPDATE comments SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL
       AND (user_id = ? OR item_id IN (SELECT id FROM items WHERE user_id = ?))`
  ).bind(nowIso(), String(id).slice(0, 64), u.id, u.id).run();
  if (!r.meta.changes) throw notFound("Comment not found");
  return json({ ok: true });
}
async function socialCounts(env, items, viewerId) {
  if (!items.length) return items;
  const ids = items.map((i) => i.id);
  const qs = ids.map(() => "?").join(",");
  const [likes, comments, mine] = await env.DB.batch([
    env.DB.prepare(`SELECT item_id, COUNT(*) AS n FROM likes WHERE item_id IN (${qs}) GROUP BY item_id`).bind(...ids),
    env.DB.prepare(`SELECT item_id, COUNT(*) AS n FROM comments WHERE item_id IN (${qs}) AND deleted_at IS NULL GROUP BY item_id`).bind(...ids),
    env.DB.prepare(`SELECT item_id FROM likes WHERE user_id = ? AND item_id IN (${qs})`).bind(viewerId || "", ...ids)
  ]);
  const L = Object.fromEntries(likes.results.map((r) => [r.item_id, r.n]));
  const C = Object.fromEntries(comments.results.map((r) => [r.item_id, r.n]));
  const M = new Set(mine.results.map((r) => r.item_id));
  return items.map((i) => ({ ...i, likes: L[i.id] || 0, comments: C[i.id] || 0, liked: M.has(i.id) }));
}

// src/webhooks.js
var MAX_ATTEMPTS = 6;
var BACKOFF_MIN = [1, 5, 30, 120, 360, 720];
async function enqueueWebhook(env, ctx, userId, event, data) {
  const u = await env.DB.prepare("SELECT webhook_url, webhook_secret FROM users WHERE id = ?").bind(userId).first();
  if (!u?.webhook_url || !u.webhook_secret) return;
  const id = newId();
  const payload = JSON.stringify({ id, type: event, created: Math.floor(Date.now() / 1e3), data });
  await env.DB.prepare(
    "INSERT INTO webhook_deliveries (id, user_id, url, event, payload, next_attempt_at) VALUES (?,?,?,?,?,?)"
  ).bind(id, userId, u.webhook_url, event, payload, Date.now()).run();
  ctx.waitUntil(attempt(env, { id, user_id: userId, url: u.webhook_url, payload, attempts: 0 }));
}
async function attempt(env, row) {
  const u = await env.DB.prepare("SELECT webhook_secret FROM users WHERE id = ?").bind(row.user_id).first();
  if (!u?.webhook_secret) {
    await env.DB.prepare("UPDATE webhook_deliveries SET status = 'failed', last_error = 'webhook removed' WHERE id = ?").bind(row.id).run();
    return;
  }
  const t = Math.floor(Date.now() / 1e3);
  const sig = await hmacHex(u.webhook_secret, `${t}.${row.payload}`);
  let error = null;
  try {
    const res = await fetch(row.url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": "GalaxyVy-Webhooks/1.0", "GalaxyVy-Signature": `t=${t},v1=${sig}`, "VyCheckout-Signature": `t=${t},v1=${sig}` },
      body: row.payload,
      redirect: "manual",
      signal: AbortSignal.timeout(1e4)
    });
    if (res.status < 200 || res.status >= 300) error = `HTTP ${res.status}`;
  } catch (e) {
    error = String(e?.message || e).slice(0, 200);
  }
  const attempts = row.attempts + 1;
  if (!error) {
    await env.DB.prepare("UPDATE webhook_deliveries SET status = 'delivered', attempts = ?, last_error = NULL WHERE id = ?").bind(attempts, row.id).run();
  } else if (attempts >= MAX_ATTEMPTS) {
    await env.DB.prepare("UPDATE webhook_deliveries SET status = 'failed', attempts = ?, last_error = ? WHERE id = ?").bind(attempts, error, row.id).run();
  } else {
    const next = Date.now() + BACKOFF_MIN[attempts - 1] * 6e4;
    await env.DB.prepare("UPDATE webhook_deliveries SET attempts = ?, last_error = ?, next_attempt_at = ? WHERE id = ?").bind(attempts, error, next, row.id).run();
  }
}
async function retryDueWebhooks(env) {
  const { results } = await env.DB.prepare(
    // First attempts normally run right away; pick them up here only if that never happened (2+ min old)
    `SELECT * FROM webhook_deliveries WHERE status = 'pending'
       AND next_attempt_at <= CASE WHEN attempts = 0 THEN ?2 ELSE ?1 END
     ORDER BY next_attempt_at LIMIT 50`
  ).bind(Date.now(), Date.now() - 12e4).all();
  await Promise.all(results.map((r) => attempt(env, r)));
}

// src/payments.js
var feeBps = (env) => parseInt(env.PLATFORM_FEE_BPS || "1600", 10);
// Profile fan subscriptions (the one plan set in Edit Profile) have their own fee: 19% by default
var profileSubFeeBps = (env) => parseInt(env.PROFILE_SUB_FEE_BPS || "1900", 10);
var feeBpsFor = (env, item) => item && item.profile_plan ? profileSubFeeBps(env) : feeBps(env);
var refBps = (env) => parseInt(env.REFERRAL_BPS || "100", 10);
async function payableItem(env, itemId) {
  if (typeof itemId !== "string" || itemId.length > 64) throw notFound("This link is not valid.");
  const item = await env.DB.prepare(
    `SELECT i.*, u.business_name, u.full_name, u.suspended, u.deleted_at AS owner_deleted
     FROM items i JOIN users u ON u.id = i.user_id WHERE i.id = ? AND i.deleted_at IS NULL`
  ).bind(itemId).first();
  if (!item || item.owner_deleted) throw notFound("This link may have been removed.");
  if (item.is_post) throw bad("This is a post, not a payment link.", "not_payable");
  if (item.suspended) throw bad("This merchant cannot accept payments right now.", "merchant_unavailable");
  if (item.expires_at && new Date(item.expires_at) < /* @__PURE__ */ new Date()) throw bad("This link has expired. Ask the sender for a new one.", "expired");
  return item;
}
function priceFor(env, item, requested) {
  if (!item.custom_amount) return item.amount_minor;
  if (requested == null || requested === "") throw bad("Enter an amount");
  const minor = toMinor(requested, item.currency);
  const min = minPaymentMinor(env, item.currency);
  const max = maxPaymentMinor(env, item.currency);
  if (minor < min) throw bad(`Minimum amount is ${majorString(min, item.currency)} ${item.currency}`);
  if (minor > max) throw bad(`Maximum amount is ${majorString(max, item.currency)} ${item.currency}`);
  return minor;
}
async function guardPayer(env, request) {
  await rateLimit(env, `order:${clientIp(request)}`, 40, 6e5);
  const user = await getSessionUser(env, request);
  if (!user) await requireHuman(env, request);
}
async function newOrder(env, request, provider) {
  const b = await readJson(request);
  await guardPayer(env, request);
  const item = await payableItem(env, b.item_id);
  if (item.type === "sub") throw bad("Subscriptions use the subscribe button", "use_subscription");
  if (item.stock != null && item.stock <= 0) throw bad("Sorry, this is sold out.", "sold_out");
  let itemAmount = priceFor(env, item, b.amount);
  if (itemAmount <= 0) throw bad("Invalid amount");
  // Dropship items can be bought several at once (one CJ order, one parcel); the price already includes delivery per item
  const quantity = item.dropship_vid ? Math.round(Number(b.quantity) || 1) : 1;
  if (!(quantity >= 1 && quantity <= DS_MAX_QTY)) throw bad(`Choose a quantity from 1 to ${DS_MAX_QTY}.`);
  itemAmount *= quantity;
  if (itemAmount > maxPaymentMinor(env, item.currency)) throw bad("That's more than the maximum for one payment. Choose fewer.");
  let discount = null, discountMinor = 0;
  if (b.discount_code && !item.custom_amount) {
    discount = await findCode(env, item.user_id, b.discount_code);
    if (discount) {
      discountMinor = Math.round(itemAmount * discount.percent / 100);
      if (itemAmount - discountMinor < minPaymentMinor(env, item.currency)) throw bad("This code would bring the price below the minimum payment.", "bad_code");
      itemAmount -= discountMinor;
    }
  }
  const ship = item.ship_required ? cleanShipping(b.shipping) : null;
  if (item.dropship_vid) await dropshipCheckoutGuard(env, item);
  if (ship && item.dropship_vid) {
    const allowed = JSON.parse(item.dropship_countries || "[]");
    const cc = String(ship.country_code || "").toUpperCase();
    if (!allowed.includes(cc)) throw bad("Sorry, this item can't be shipped to that country.", "ship_country");
    ship.country_code = cc; ship.country = DS_COUNTRIES[cc] || ship.country;
    if (!ship.region) throw bad("Enter your state / province for delivery", "shipping_required");
    if (!ship.postal) throw bad("Enter your postal code for delivery", "shipping_required");
  }
  const shipFee = ship ? item.ship_fee_minor || 0 : 0;
  const amount = itemAmount + shipFee;
  const payer_name = str(b.payer_name, { max: 120, field: "Your name" }) || null;
  const payer_email = b.payer_email ? emailOf(b.payer_email) : null;
  // Every buyer gets a receipt (and the seller has proof if there is a dispute). The seller charging in person from their own dashboard may skip it.
  if (!payer_email) {
    const viewer = await getSessionUser(env, request).catch(() => null);
    if (!viewer || viewer.id !== item.user_id) throw bad("Enter your email for the receipt", "email_required");
  }
  const payer_note = str(b.payer_note, { max: 300, field: "Message" }) || null;
  const ship_json = ship ? JSON.stringify(ship) : null;
  let option = null;
  if (item.dropship_vid) {
    const vs = dsVariants(item);
    if (vs.length > 1) {
      option = vs.find((v) => v.vid === String(b.option || ""));
      if (!option) throw bad("Choose a size / colour first.", "option_required");
    } else option = vs[0];
    if (option.out) throw bad(`Sorry, ${option.name || "this option"} is sold out. Choose another.`, "option_sold_out");
  }
  const order = {
    id: newId(),
    item_id: item.id,
    owner_id: item.user_id,
    provider,
    amount_minor: amount,
    currency: item.currency,
    payer_name,
    payer_email,
    payer_note,
    ship_json,
    ship_fee_minor: shipFee,
    discount_id: discount?.id || null,
    discount_minor: discountMinor,
    option_vid: option?.vid || null,
    option_name: option?.name || null,
    quantity
  };
  await env.DB.prepare("INSERT INTO orders (id, item_id, owner_id, provider, amount_minor, currency, payer_name, payer_email, payer_note, ship_json, ship_fee_minor, discount_id, discount_minor, option_vid, option_name, quantity) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)").bind(order.id, order.item_id, order.owner_id, provider, amount, item.currency, payer_name, payer_email, payer_note, ship_json, shipFee, order.discount_id, discountMinor, order.option_vid, order.option_name, order.quantity).run();
  return { order, item, body: b };
}
async function recordPayment(env, ctx, order, p) {
  if (p.currency !== order.currency || p.grossMinor !== order.amount_minor) {
    await audit(env, null, "payment_amount_mismatch", order.id || p.subscriptionId, { expected: [order.amount_minor, order.currency], got: [p.grossMinor, p.currency], ref: p.providerRef });
    ctx.waitUntil(alert(env, "Payment amount did not match", [
      `Provider: ${p.provider} ${p.providerRef}`,
      `Expected: ${money(order.amount_minor, order.currency)}`,
      `Got: ${money(p.grossMinor, p.currency)}`,
      "Nothing was credited. Check it in the Stripe dashboard."
    ]));
    throw new HttpError(409, "Payment amount did not match the order. It has been flagged for review.", "amount_mismatch");
  }
  const item = await env.DB.prepare("SELECT id, type, name, file_key, dropship_vid, profile_plan FROM items WHERE id = ?").bind(order.item_id).first();
  const downloadToken = item?.file_key ? newDownloadToken() : null;
  const owner = await env.DB.prepare("SELECT id, email, referrer_id, notify_sales, business_name, full_name FROM users WHERE id = ?").bind(order.owner_id).first();
  const gross = p.grossMinor;
  const fee = Math.round(gross * feeBpsFor(env, item) / 1e4);
  const net = gross - fee;
  const referrer = owner?.referrer_id && owner.referrer_id !== owner.id ? owner.referrer_id : null;
  const refAmt = referrer ? Math.round(gross * refBps(env) / 1e4) : 0;
  const ownerAvail = item?.dropship_vid && order.ship_json ? DS_HELD_UNTIL : await availableAtFor(env, order.owner_id);
  const refAvail = referrer ? await availableAtFor(env, referrer) : null;
  const payerName = order.payer_name || p.payerName || "";
  const payerEmail = order.payer_email || p.payerEmail || "";
  const txnId = newId();
  const onlyIfNew = "WHERE EXISTS (SELECT 1 FROM transactions WHERE id = ?)";
  const stmts = [
    env.DB.prepare(
      `INSERT OR IGNORE INTO transactions
        (id, owner_id, item_id, item_type, order_id, provider, provider_ref, description, payer_name, payer_email, payer_note,
         currency, gross_minor, fee_minor, net_minor, referrer_id, referral_minor, subscription_id,
         ship_json, ship_fee_minor, ship_status, download_token, discount_code, discount_minor, dest_account)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,(SELECT code FROM discount_codes WHERE id = ?),?,?)`
    ).bind(
      txnId,
      order.owner_id,
      order.item_id,
      item?.type || null,
      order.id || null,
      p.provider,
      p.providerRef,
      item?.name ? `${item.name}${order.option_name ? ` (${order.option_name})` : ""}${(order.quantity || 1) > 1 ? ` \u00D7${order.quantity}` : ""}`.slice(0, 200) : null,
      payerName.slice(0, 120) || null,
      payerEmail.slice(0, 254) || null,
      order.payer_note || null,
      order.currency,
      gross,
      fee,
      net,
      referrer,
      refAmt,
      p.subscriptionId || null,
      order.ship_json || null,
      order.ship_fee_minor || 0,
      order.ship_json ? "to_ship" : null,
      downloadToken,
      order.discount_id || null,
      order.discount_minor || 0,
      p.destAccount || null
    )
  ];
  // Connect payments are already in the creator's Stripe account; only money GalaxyVy holds goes in the ledger
  if (!p.destAccount) stmts.push(env.DB.prepare(`INSERT INTO ledger (id, user_id, currency, amount_minor, kind, txn_id, available_at) SELECT ?,?,?,?,'sale',?,? ${onlyIfNew}`).bind(newId(), order.owner_id, order.currency, net, txnId, ownerAvail, txnId));
  if (order.id) stmts.push(env.DB.prepare("UPDATE orders SET status = 'paid' WHERE id = ?").bind(order.id));
  if (order.discount_id) stmts.push(env.DB.prepare(`UPDATE discount_codes SET uses = uses + 1 WHERE id = ? AND EXISTS (SELECT 1 FROM transactions WHERE id = ?)`).bind(order.discount_id, txnId));
  if (referrer && refAmt > 0) {
    stmts.push(env.DB.prepare(`INSERT INTO ledger (id, user_id, currency, amount_minor, kind, txn_id, available_at) SELECT ?,?,?,?,'referral',?,? ${onlyIfNew}`).bind(newId(), referrer, order.currency, refAmt, txnId, refAvail, txnId));
  }
  await env.DB.batch(stmts);
  const txn = await env.DB.prepare("SELECT * FROM transactions WHERE provider = ? AND provider_ref = ?").bind(p.provider, p.providerRef).first();
  if (txn.id === txnId) {
    await env.DB.prepare("UPDATE items SET stock = stock - 1 WHERE id = ? AND stock IS NOT NULL AND stock > 0").bind(order.item_id).run();
    if (item?.dropship_vid && txn.ship_json) {
      await env.DB.prepare("INSERT OR IGNORE INTO dropship_orders (id, txn_id, item_id, owner_id, status, vid, option_name, quantity) VALUES (?,?,?,?, 'pending', ?, ?, ?)").bind(newId(), txn.id, order.item_id, order.owner_id, order.option_vid || item.dropship_vid, order.option_name || null, order.quantity || 1).run();
      ctx.waitUntil(dropshipRun(env).catch((e) => console.error("dropship", e)));
    }
    const method = "Card";
    const business = owner?.business_name || owner?.full_name || "GalaxyVy";
    await enqueueWebhook(env, ctx, txn.owner_id, "payment.succeeded", {
      transaction_id: txn.id,
      item_id: txn.item_id,
      item_type: txn.item_type,
      description: txn.description,
      amount: toMajor(gross, txn.currency),
      net_amount: toMajor(net, txn.currency),
      currency: txn.currency,
      payer_name: txn.payer_name,
      payer_note: txn.payer_note,
      payment_method: method,
      shipping: txn.ship_json ? JSON.parse(txn.ship_json) : null,
      shipping_fee: toMajor(txn.ship_fee_minor || 0, txn.currency),
      subscription_id: txn.subscription_id,
      created_at: txn.created_at
    });
    const base2 = env.APP_URL || "";
    if (txn.payer_email) ctx.waitUntil(payerReceiptEmail(env, {
      to: txn.payer_email,
      business,
      description: txn.description,
      grossMinor: gross,
      currency: txn.currency,
      txnId: txn.id,
      method,
      cancelUrl: p.cancelUrl,
      shipping: txn.ship_json ? JSON.parse(txn.ship_json) : null,
      downloadUrl: txn.download_token ? `${base2}/api/download/${txn.download_token}` : null
    }));
    if (owner?.notify_sales && owner.email) ctx.waitUntil(saleAlertEmail(env, {
      to: owner.email,
      description: txn.description,
      grossMinor: gross,
      netMinor: net,
      currency: txn.currency,
      availableAt: txn.dest_account || ownerAvail === DS_HELD_UNTIL ? null : ownerAvail,
      dropship: !!(item?.dropship_vid && txn.ship_json),
      viaStripe: !!txn.dest_account,
      payerName: txn.payer_name,
      payerEmail: txn.payer_email,
      payerNote: txn.payer_note,
      appUrl: base2 || "your dashboard",
      shipping: txn.ship_json ? JSON.parse(txn.ship_json) : null
    }));
  }
  return txn;
}
// Card disputes: the seller pays Stripe's dispute fee, and gets the money back if GalaxyVy wins the dispute
var disputeFeeOf = (env, obj, sign) => {
  // sign -1: the fee Stripe charged when the dispute opened; +1: a fee Stripe gave back after a win
  const bts = Array.isArray(obj.balance_transactions) ? obj.balance_transactions : [];
  const bt = bts.find((b) => b && typeof b === "object" && (sign < 0 ? b.amount < 0 : b.amount > 0));
  if (bt && typeof bt.fee === "number") return { amount: sign < 0 ? Math.max(0, bt.fee) : Math.max(0, -bt.fee), currency: String(bt.currency || "usd").toUpperCase() };
  return sign < 0 ? { amount: parseInt(env.DISPUTE_FEE_MINOR || "1500", 10), currency: (env.DISPUTE_FEE_CURRENCY || "USD").toUpperCase() } : { amount: 0, currency: "USD" };
};
async function disputeFee(env, ctx, txn, obj, sign) {
  const f = disputeFeeOf(env, obj, sign);
  if (!(f.amount > 0)) return;
  const note = `${sign < 0 ? "dispute-fee" : "dispute-fee-back"}:${obj.id}`;
  await env.DB.prepare(
    "INSERT INTO ledger (id, user_id, currency, amount_minor, kind, txn_id, note) SELECT ?,?,?,?,'adjustment',?,? WHERE NOT EXISTS (SELECT 1 FROM ledger WHERE txn_id = ? AND note = ?)"
  ).bind(newId(), txn.owner_id, f.currency, sign * f.amount, txn.id, note, txn.id, note).run();
}
async function disputeWon(env, ctx, txn, obj) {
  const ref = `dispute-${obj.id}`;
  const r = await env.DB.prepare("SELECT id, amount_minor FROM refunds WHERE provider_refund_id = ? AND txn_id = ?").bind(ref, txn.id).first();
  if (!r) return;
  const done = `dispute-won:${obj.id}`;
  if (await env.DB.prepare("SELECT 1 FROM ledger WHERE txn_id = ? AND note = ?").bind(txn.id, done).first()) return;
  // Give back exactly what was taken for this dispute (seller and referrer), and undo the refund on the transaction
  const { results: taken } = await env.DB.prepare("SELECT user_id, currency, kind, amount_minor FROM ledger WHERE txn_id = ? AND note = ? AND kind IN ('refund','referral_reversal')").bind(txn.id, ref).all();
  const stmts = taken.map((x) => env.DB.prepare("INSERT INTO ledger (id, user_id, currency, amount_minor, kind, txn_id, note) VALUES (?,?,?,?,'adjustment',?,?)").bind(newId(), x.user_id, x.currency, -x.amount_minor, txn.id, done));
  if (!taken.length) stmts.push(env.DB.prepare("INSERT INTO ledger (id, user_id, currency, amount_minor, kind, txn_id, note) VALUES (?,?,?,0,'adjustment',?,?)").bind(newId(), txn.owner_id, txn.currency, txn.id, done));
  stmts.push(env.DB.prepare(
    `UPDATE transactions SET refunded_minor = MAX(0, refunded_minor - ?),
       status = CASE WHEN refunded_minor - ? <= 0 THEN 'succeeded' ELSE 'partially_refunded' END WHERE id = ?`
  ).bind(r.amount_minor, r.amount_minor, txn.id));
  await env.DB.batch(stmts);
  await disputeFee(env, ctx, txn, obj, 1);
  // Connect sale: the creator's share was reversed from their Stripe account; pay it back to them as balance
  const owner = await env.DB.prepare("SELECT email FROM users WHERE id = ?").bind(txn.owner_id).first();
  if (txn.dest_account) {
    const back = Math.round(r.amount_minor * txn.net_minor / txn.gross_minor);
    await env.DB.prepare("INSERT INTO ledger (id, user_id, currency, amount_minor, kind, txn_id, note) VALUES (?,?,?,?,'adjustment',?,?)").bind(newId(), txn.owner_id, txn.currency, back, txn.id, done + ":connect").run();
  }
  if (owner?.email) ctx.waitUntil(sendEmail(env, { to: owner.email, subject: "\u2705 You won a card dispute", text: `The bank decided in your favour on the dispute for "${txn.description || "a payment"}". The money is back in your GalaxyVy balance.` }));
  ctx.waitUntil(alert(env, "Dispute won", [`Transaction ${txn.id}`, `Amount: ${money(r.amount_minor, txn.currency)} returned to the seller's balance`]));
}
async function applyRefund(env, ctx, txn, provider, refundRef, amountMinor) {
  const remaining = txn.gross_minor - txn.refunded_minor;
  const d = Math.min(Math.max(0, amountMinor), remaining);
  if (d <= 0) return;
  const refundId = newId();
  const merchantBack = Math.round(d * txn.net_minor / txn.gross_minor);
  const referralBack = txn.referral_minor ? Math.round(d * txn.referral_minor / txn.gross_minor) : 0;
  const holdOf = async (kind) => {
    const r = await env.DB.prepare("SELECT available_at FROM ledger WHERE txn_id = ? AND kind = ?").bind(txn.id, kind).first();
    return r?.available_at && r.available_at > nowIso() ? r.available_at : null;
  };
  const onlyIfNew = "WHERE EXISTS (SELECT 1 FROM refunds WHERE id = ?)";
  const stmts = [
    env.DB.prepare("INSERT OR IGNORE INTO refunds (id, provider, provider_refund_id, txn_id, amount_minor) VALUES (?,?,?,?,?)").bind(refundId, provider, refundRef, txn.id, d),
    env.DB.prepare(
      `UPDATE transactions SET refunded_minor = refunded_minor + ?,
         status = CASE WHEN refunded_minor + ? >= gross_minor THEN 'refunded' ELSE 'partially_refunded' END
       WHERE id = ? AND EXISTS (SELECT 1 FROM refunds WHERE id = ?)`
    ).bind(d, d, txn.id, refundId)
  ];
  // GalaxyVy keeps its fee on refunds: the seller covers the whole refund. For Connect sales the creator's share is
  // reversed from their Stripe account (reverseCreatorShare) and the fee part is owed on their GalaxyVy balance.
  const sellerPays = txn.dest_account ? d - merchantBack : d;
  if (sellerPays > 0) stmts.push(env.DB.prepare(`INSERT INTO ledger (id, user_id, currency, amount_minor, kind, txn_id, note, available_at) SELECT ?,?,?,?,'refund',?,?,? ${onlyIfNew}`).bind(newId(), txn.owner_id, txn.currency, -sellerPays, txn.id, refundRef, txn.dest_account ? null : await holdOf("sale"), refundId));
  if (txn.referrer_id && referralBack > 0) {
    stmts.push(env.DB.prepare(`INSERT INTO ledger (id, user_id, currency, amount_minor, kind, txn_id, note, available_at) SELECT ?,?,?,?,'referral_reversal',?,?,? ${onlyIfNew}`).bind(newId(), txn.referrer_id, txn.currency, -referralBack, txn.id, refundRef, await holdOf("referral"), refundId));
  }
  await env.DB.batch(stmts);
  const applied = await env.DB.prepare("SELECT 1 FROM refunds WHERE id = ?").bind(refundId).first();
  if (!applied) return;
  if (txn.dest_account) ctx.waitUntil(reverseCreatorShare(env, ctx, txn).catch((e) => console.error("transfer reversal", e)));
  await enqueueWebhook(env, ctx, txn.owner_id, "payment.refunded", {
    transaction_id: txn.id,
    refunded_amount: toMajor(d, txn.currency),
    currency: txn.currency
  });
  const bal = await env.DB.prepare(
    `SELECT (SELECT COALESCE(SUM(amount_minor),0) FROM ledger WHERE user_id = ?1 AND currency = ?2)
          - (SELECT COALESCE(SUM(amount_minor),0) FROM withdrawals WHERE user_id = ?1 AND currency = ?2 AND status != 'rejected') AS b`
  ).bind(txn.owner_id, txn.currency).first();
  if (bal.b < 0) {
    const u = await env.DB.prepare("SELECT email FROM users WHERE id = ?").bind(txn.owner_id).first();
    ctx.waitUntil(alert(env, "Merchant balance is negative after a refund", [
      `Merchant: ${u?.email}`,
      `Balance: ${money(bal.b, txn.currency)}`,
      `Refund: ${money(d, txn.currency)} on ${txn.id}`,
      "Their next sales will cover it; withdrawals are blocked until then."
    ]));
  }
}
// Refund on a Connect payment: take the creator's share of everything refunded so far back from their account
// (skipped if it was already reversed, e.g. "reverse transfer" ticked in the Stripe dashboard)
async function reverseCreatorShare(env, ctx, txn) {
  const t = await env.DB.prepare("SELECT * FROM transactions WHERE id = ?").bind(txn.id).first();
  const pi = await stripe(env, `/v1/payment_intents/${t.provider_ref}?expand[]=latest_charge.transfer`);
  const tr = pi.ok ? pi.data?.latest_charge?.transfer : null;
  if (!tr || typeof tr !== "object") return;
  const target = Math.min(tr.amount, Math.round(t.refunded_minor * t.net_minor / t.gross_minor));
  const due = target - (tr.amount_reversed || 0);
  if (due <= 0) return;
  const r = await stripe(env, `/v1/transfers/${tr.id}/reversals`, { method: "POST", idempotencyKey: `rev-${t.id}-${target}`, form: { amount: String(due), "metadata[txn_id]": t.id } });
  if (!r.ok) ctx.waitUntil(alert(env, "Couldn't take a refund back from a creator", [
    `Transaction ${t.id}: ${money(due, t.currency)} from ${t.dest_account}`,
    `Stripe: ${r.data?.error?.message || r.status}`,
    "Reverse the transfer in the Stripe dashboard (Connect \u2192 the creator \u2192 Transfers)."
  ]));
}
async function receiptView(env, txn) {
  const owner = await env.DB.prepare("SELECT business_name, full_name FROM users WHERE id = ?").bind(txn.owner_id).first();
  return {
    id: txn.id,
    amount: toMajor(txn.gross_minor, txn.currency),
    currency: txn.currency,
    description: txn.description,
    business: owner?.business_name || owner?.full_name || "GalaxyVy",
    method: "Card",
    created_at: txn.created_at,
    download_url: txn.download_token ? `${(env.APP_URL || "").replace(/\/$/, "")}/api/download/${txn.download_token}` : null
  };
}
var stripeBase = (env) => env.STRIPE_API_BASE || "https://api.stripe.com";
var STRIPE_VERSION = "2024-06-20";
async function stripe(env, path, { method = "GET", form, idempotencyKey, account } = {}) {
  if (!env.STRIPE_SECRET_KEY) throw new HttpError(503, "Card payments are not set up", "stripe_unconfigured");
  const headers = { Authorization: `Bearer ${env.STRIPE_SECRET_KEY}`, "Stripe-Version": STRIPE_VERSION };
  if (account) headers["Stripe-Account"] = account;  // act on a seller's own (Express) Stripe account
  if (form) headers["Content-Type"] = "application/x-www-form-urlencoded";
  if (idempotencyKey) headers["Idempotency-Key"] = idempotencyKey;
  const res = await fetch(`${stripeBase(env)}${path}`, { method, headers, body: form ? new URLSearchParams(form).toString() : void 0 });
  const data = await res.json().catch(() => null);
  return { ok: res.ok, status: res.status, data };
}
async function stripeCreateIntent(env, request) {
  const { order, item, body } = await newOrder(env, request, "stripe");
  let email = "";
  if (body.payer_email) email = emailOf(body.payer_email);
  // Dropship sales stay with GalaxyVy until CJ ships them (auto-payouts send them on after that)
  const dest = item.dropship_vid ? null : await sellerDest(env, item.user_id);
  const form = {
    amount: String(order.amount_minor),
    currency: order.currency.toLowerCase(),
    description: String(item.name).slice(0, 200),
    ...dest ? { "transfer_data[destination]": dest, application_fee_amount: String(Math.round(order.amount_minor * feeBpsFor(env, item) / 1e4)) } : {},
    "payment_method_types[]": "card",
    "metadata[order_id]": order.id,
    "metadata[item_id]": item.id
  };
  if (email) {
    form.receipt_email = email;
    form["metadata[payer_email]"] = email;
  }
  const r = await stripe(env, "/v1/payment_intents", { method: "POST", idempotencyKey: `pi-${order.id}`, form });
  if (!r.ok || !r.data?.client_secret) {
    console.error("Stripe create failed", r.status, JSON.stringify(r.data?.error));
    throw new HttpError(502, "Could not start card payment");
  }
  await env.DB.prepare("UPDATE orders SET provider_order_id = ? WHERE id = ?").bind(r.data.id, order.id).run();
  return json({ client_secret: r.data.client_secret, intent_id: r.data.id });
}
async function recordFromIntent(env, ctx, pi, payer = {}) {
  const orderId = pi?.metadata?.order_id;
  const order = orderId && await env.DB.prepare("SELECT * FROM orders WHERE id = ? AND provider = 'stripe'").bind(orderId).first();
  if (!order || order.provider_order_id !== pi.id) throw notFound("Order not found");
  if (pi.status !== "succeeded") throw new HttpError(402, "The card payment did not complete.", "not_paid");
  return recordPayment(env, ctx, order, {
    provider: "stripe",
    providerRef: pi.id,
    grossMinor: pi.amount_received,
    currency: String(pi.currency).toUpperCase(),
    payerName: payer.name || "",
    payerEmail: payer.email || pi.metadata?.payer_email || pi.receipt_email || "",
    destAccount: pi.transfer_data?.destination || null
  });
}
async function stripeConfirm(env, request, ctx) {
  const b = await readJson(request);
  if (typeof b.intent_id !== "string" || !/^pi_[A-Za-z0-9]+$/.test(b.intent_id)) throw bad("Invalid payment");
  const r = await stripe(env, `/v1/payment_intents/${b.intent_id}?expand[]=latest_charge`);
  if (!r.ok) throw notFound("Payment not found");
  const bd = r.data.latest_charge?.billing_details || {};
  const txn = await recordFromIntent(env, ctx, r.data, { name: bd.name, email: bd.email });
  return json({ receipt: await receiptView(env, txn) });
}
async function verifyStripeSignature(env, header, raw) {
  if (!env.STRIPE_WEBHOOK_SECRET || !header) return false;
  const parts = Object.fromEntries(header.split(",").map((p) => p.split("=")).filter((p) => p.length === 2).map(([k, v]) => [k.trim(), v.trim()]));
  const sigs = header.split(",").filter((p) => p.trim().startsWith("v1=")).map((p) => p.trim().slice(3));
  const t = parseInt(parts.t, 10);
  if (!t || Math.abs(Date.now() / 1e3 - t) > 300) return false;
  const expected = await hmacHex(env.STRIPE_WEBHOOK_SECRET, `${t}.${raw}`);
  return sigs.some((s) => safeEqual(s, expected));
}
async function stripeOneTimeEvent(env, ctx, event) {
  const obj = event.data?.object || {};
  if (event.type === "payment_intent.succeeded") {
    if (obj.metadata?.order_id) await recordFromIntent(env, ctx, obj).catch((e) => {
      if (!(e instanceof HttpError)) throw e;
    });
    return true;
  }
  if (event.type === "charge.refunded") {
    const txn = obj.payment_intent && await env.DB.prepare("SELECT * FROM transactions WHERE provider = 'stripe' AND provider_ref = ?").bind(obj.payment_intent).first();
    if (txn) await applyRefund(env, ctx, txn, "stripe", `${obj.id}:${obj.amount_refunded}`, obj.amount_refunded - txn.refunded_minor);
    return true;
  }
  if (event.type === "charge.dispute.created") {
    const dtxn = obj.payment_intent && await env.DB.prepare("SELECT * FROM transactions WHERE provider = 'stripe' AND provider_ref = ?").bind(obj.payment_intent).first();
    if (dtxn) ctx.waitUntil(dropshipDispute(env, dtxn).catch((e) => console.error("dropship dispute", e)));
    ctx.waitUntil(alert(env, "New card dispute (chargeback)", [
      `Amount: ${money(obj.amount, String(obj.currency || "usd").toUpperCase())}`,
      `Reason: ${obj.reason}`,
      `Respond in the Stripe dashboard: https://dashboard.stripe.com/disputes/${obj.id}`
    ]));
    return true;
  }
  if (event.type === "charge.dispute.funds_withdrawn") {
    const txn = obj.payment_intent && await env.DB.prepare("SELECT * FROM transactions WHERE provider = 'stripe' AND provider_ref = ?").bind(obj.payment_intent).first();
    if (txn) {
      await applyRefund(env, ctx, txn, "stripe", `dispute-${obj.id}`, obj.amount);
      await disputeFee(env, ctx, txn, obj, -1);
    }
    return true;
  }
  if (event.type === "charge.dispute.funds_reinstated") {
    const txn = obj.payment_intent && await env.DB.prepare("SELECT * FROM transactions WHERE provider = 'stripe' AND provider_ref = ?").bind(obj.payment_intent).first();
    if (txn) await disputeWon(env, ctx, txn, obj);
    return true;
  }
  return false;
}

// src/subscriptions.js
var CYCLES = {
  WEEKLY: { stripe: ["week", 1] },
  MONTHLY: { stripe: ["month", 1] },
  QUARTERLY: { stripe: ["month", 3] },
  ANNUALLY: { stripe: ["year", 1] }
};
var cycleOf = (c) => CYCLES[c] || CYCLES.MONTHLY;
var cancelUrl = (env, row) => `${(env.APP_URL || "").replace(/\/$/, "")}/?cancel_sub=${encodeURIComponent(row.cancel_token)}`;
var orderFor = (row) => ({ id: null, owner_id: row.owner_id, item_id: row.item_id, amount_minor: row.amount_minor, currency: row.currency });
async function startRow(env, request, provider) {
  const b = await readJson(request);
  await guardPayer(env, request);
  const item = await payableItem(env, b.item_id);
  if (item.type !== "sub") throw bad("This link is not a subscription");
  if (item.hidden) throw bad("This subscription plan is no longer available.", "plan_retired");
  const signedIn = await getSessionUser(env, request);
  // Profile subscriptions unlock posts, so they must belong to an account: sign in (Google or email) first
  if (item.profile_plan) {
    if (!signedIn) throw new HttpError(401, "Please sign in to subscribe, so your subscriber posts unlock on any device.", "login_required");
    if (signedIn.id === item.user_id) throw bad("You can't subscribe to your own profile.");
    if (!signedIn.email_verified) throw bad("Confirm your email address first — check your inbox for our link, then try again.", "email_unverified");
  }
  const row = {
    id: newId(),
    item_id: item.id,
    owner_id: item.user_id,
    provider,
    payer_email: item.profile_plan ? emailOf(signedIn.email) : emailOf(b.email),
    payer_name: str(b.name, { max: 120, field: "Name" }) || null,
    amount_minor: item.amount_minor,
    currency: item.currency,
    cycle: item.cycle || "MONTHLY",
    cancel_token: randomToken(24),
    payer_user_id: signedIn && signedIn.id !== item.user_id ? signedIn.id : null
  };
  await env.DB.prepare(
    `INSERT INTO subscriptions (id, item_id, owner_id, provider, payer_email, payer_name, amount_minor, currency, cycle, cancel_token, payer_user_id)
     VALUES (?,?,?,?,?,?,?,?,?,?,?)`
  ).bind(row.id, row.item_id, row.owner_id, provider, row.payer_email, row.payer_name, row.amount_minor, row.currency, row.cycle, row.cancel_token, row.payer_user_id).run();
  return { row, item };
}
function subReceipt(env, row, item, business, extra = {}) {
  return {
    id: row.id,
    amount: toMajor(row.amount_minor, row.currency),
    currency: row.currency,
    description: `${item.name} (${row.cycle.toLowerCase()})`,
    business,
    method: "Card",
    created_at: nowIso(),
    ...extra
  };
}
async function setStatus(env, row, status) {
  if (row.status === status) return;
  const now = nowIso();
  await env.DB.prepare(
    `UPDATE subscriptions SET status = ?,
       activated_at = CASE WHEN ? = 'active' AND activated_at IS NULL THEN ? ELSE activated_at END,
       cancelled_at = CASE WHEN ? = 'cancelled' THEN ? ELSE cancelled_at END
     WHERE id = ?`
  ).bind(status, status, now, status, now, row.id).run();
  row.status = status;
}
async function ensureStripeProduct(env, item) {
  if (item.stripe_product_id) return item.stripe_product_id;
  const r = await stripe(env, "/v1/products", {
    method: "POST",
    idempotencyKey: `prod-${item.id}`,
    form: { name: String(item.name).slice(0, 200), "metadata[item_id]": item.id }
  });
  if (!r.ok) {
    console.error("Stripe product failed", JSON.stringify(r.data?.error));
    throw new HttpError(502, "Could not set up the subscription");
  }
  await env.DB.prepare("UPDATE items SET stripe_product_id = ? WHERE id = ?").bind(r.data.id, item.id).run();
  return r.data.id;
}
async function stripeSubscribe(env, request) {
  const peek = await readJson(request.clone());
  const target = await payableItem(env, peek.item_id);
  if (target.type !== "sub") throw bad("This link is not a subscription");
  if (target.hidden) throw bad("This subscription plan is no longer available.", "plan_retired");
  const dest = await sellerDest(env, target.user_id);
  const { row, item } = await startRow(env, request, "stripe");
  if (dest) await env.DB.prepare("UPDATE subscriptions SET dest_account = ? WHERE id = ?").bind(dest, row.id).run();
  const product = await ensureStripeProduct(env, item);
  const cust = await stripe(env, "/v1/customers", {
    method: "POST",
    idempotencyKey: `cus-${row.id}`,
    form: { email: row.payer_email, ...row.payer_name ? { name: row.payer_name } : {}, "metadata[sub_id]": row.id }
  });
  if (!cust.ok) throw new HttpError(502, "Could not start the subscription");
  const [interval, count] = cycleOf(row.cycle).stripe;
  const sub = await stripe(env, "/v1/subscriptions", {
    method: "POST",
    idempotencyKey: `sub-${row.id}`,
    form: {
      customer: cust.data.id,
      "items[0][price_data][currency]": row.currency.toLowerCase(),
      "items[0][price_data][product]": product,
      "items[0][price_data][unit_amount]": String(row.amount_minor),
      "items[0][price_data][recurring][interval]": interval,
      "items[0][price_data][recurring][interval_count]": String(count),
      payment_behavior: "default_incomplete",
      "payment_settings[save_default_payment_method]": "on_subscription",
      "payment_settings[payment_method_types][]": "card",
      "metadata[sub_id]": row.id,
      "metadata[item_id]": item.id,
      ...dest ? { "transfer_data[destination]": dest, application_fee_percent: String(feeBpsFor(env, item) / 100) } : {},
      "expand[]": "latest_invoice.payment_intent"
    }
  });
  const secret = sub.data?.latest_invoice?.payment_intent?.client_secret;
  if (!sub.ok || !secret) {
    console.error("Stripe subscription failed", JSON.stringify(sub.data?.error));
    throw new HttpError(502, "Could not start the subscription");
  }
  await env.DB.prepare("UPDATE subscriptions SET provider_sub_id = ?, stripe_customer_id = ? WHERE id = ?").bind(sub.data.id, cust.data.id, row.id).run();
  return json({ client_secret: secret, subscription_id: sub.data.id });
}
async function recordStripeInvoice(env, ctx, row, inv) {
  if (!inv || inv.status !== "paid" || !inv.amount_paid) return null;
  const piId = typeof inv.payment_intent === "string" ? inv.payment_intent : inv.payment_intent?.id;
  const txn = await recordPayment(env, ctx, orderFor(row), {
    provider: "stripe",
    providerRef: piId || inv.id,
    grossMinor: inv.amount_paid,
    currency: String(inv.currency).toUpperCase(),
    payerName: row.payer_name,
    payerEmail: row.payer_email,
    subscriptionId: row.id,
    cancelUrl: cancelUrl(env, row),
    destAccount: inv.transfer_data?.destination || row.dest_account || null
  });
  await setStatus(env, row, "active");
  return txn;
}
async function stripeSubscribeConfirm(env, request, ctx) {
  const b = await readJson(request);
  if (typeof b.subscription_id !== "string" || !/^sub_[A-Za-z0-9]+$/.test(b.subscription_id)) throw bad("Invalid subscription");
  const row = await env.DB.prepare("SELECT * FROM subscriptions WHERE provider = 'stripe' AND provider_sub_id = ?").bind(b.subscription_id).first();
  if (!row) throw notFound("Subscription not found");
  const r = await stripe(env, `/v1/subscriptions/${b.subscription_id}?expand[]=latest_invoice`);
  if (!r.ok || r.data.metadata?.sub_id !== row.id) throw notFound("Subscription not found");
  const txn = await recordStripeInvoice(env, ctx, row, r.data.latest_invoice);
  if (!txn) throw new HttpError(402, "The first payment has not gone through yet.", "not_paid");
  return json({ receipt: { ...await receiptView(env, txn), subscription: true } });
}
var STRIPE_STATUS = { active: "active", trialing: "active", past_due: "past_due", unpaid: "past_due", canceled: "cancelled", incomplete_expired: "cancelled" };
async function stripeSubscriptionEvent(env, ctx, event) {
  const obj = event.data?.object || {};
  if (event.type === "invoice.paid" || event.type === "invoice.payment_failed") {
    const r = await stripe(env, `/v1/invoices/${obj.id}`);
    const inv = r.ok ? r.data : null;
    const subId = inv?.subscription;
    const row = subId && await env.DB.prepare("SELECT * FROM subscriptions WHERE provider = 'stripe' AND provider_sub_id = ?").bind(subId).first();
    if (!row) return true;
    if (event.type === "invoice.paid") await recordStripeInvoice(env, ctx, row, inv).catch((e) => {
      if (!(e instanceof HttpError)) throw e;
    });
    else if (row.status === "active") await setStatus(env, row, "past_due");
    return true;
  }
  if (event.type === "customer.subscription.deleted" || event.type === "customer.subscription.updated") {
    const row = await env.DB.prepare("SELECT * FROM subscriptions WHERE provider = 'stripe' AND provider_sub_id = ?").bind(obj.id).first();
    const st = event.type === "customer.subscription.deleted" ? "cancelled" : STRIPE_STATUS[obj.status];
    if (row && st && !(row.status === "pending" && st === "past_due")) await setStatus(env, row, st);
    return true;
  }
  return false;
}
async function cancelAtProvider(env, row, reason) {
  if (row.status === "cancelled") return;
  if (row.provider_sub_id) {
    const r = row.provider === "stripe" ? await stripe(env, `/v1/subscriptions/${row.provider_sub_id}`, { method: "DELETE" }) : { ok: true };
    if (!r.ok && ![404, 422].includes(r.status)) {
      console.error("Cancel failed", row.provider, r.status, JSON.stringify(r.data));
      throw new HttpError(502, "Could not cancel with the payment provider. Please try again.");
    }
  }
  await setStatus(env, row, "cancelled");
}
async function merchantCancel(env, request, id) {
  const u = await requireUser(env, request);
  const row = await env.DB.prepare("SELECT * FROM subscriptions WHERE id = ? AND owner_id = ?").bind(id, u.id).first();
  if (!row) throw notFound("Subscription not found");
  await cancelAtProvider(env, row, "Cancelled by the merchant");
  await audit(env, u.id, "subscription_cancel", id);
  return json({ ok: true });
}
async function rowByToken(env, token) {
  if (typeof token !== "string" || token.length < 20 || token.length > 64) throw notFound("This cancel link is not valid.");
  const row = await env.DB.prepare(
    `SELECT s.*, i.name AS item_name, u.business_name, u.full_name FROM subscriptions s
     JOIN items i ON i.id = s.item_id JOIN users u ON u.id = s.owner_id WHERE s.cancel_token = ?`
  ).bind(token).first();
  if (!row) throw notFound("This cancel link is not valid.");
  return row;
}
async function publicLookup(env, request) {
  const row = await rowByToken(env, (await readJson(request)).token);
  return json({
    item: row.item_name,
    business: row.business_name || row.full_name,
    amount: toMajor(row.amount_minor, row.currency),
    currency: row.currency,
    cycle: row.cycle,
    status: row.status,
    email: row.payer_email.replace(/^(.).*(@.*)$/, "$1\u2022\u2022\u2022$2")
  });
}
async function publicCancel(env, request) {
  const row = await rowByToken(env, (await readJson(request)).token);
  await cancelAtProvider(env, row, "Cancelled by the subscriber");
  return json({ ok: true });
}
async function listForOwner(env, ownerId) {
  const { results } = await env.DB.prepare(
    `SELECT s.id, s.item_id, s.provider, s.payer_email, s.payer_name, s.amount_minor, s.currency, s.cycle, s.status, s.created_at, s.activated_at, s.cancelled_at
     FROM subscriptions s WHERE s.owner_id = ? AND s.status != 'pending' ORDER BY s.created_at DESC LIMIT 500`
  ).bind(ownerId).all();
  return results.map((s) => ({ ...s, amount: toMajor(s.amount_minor, s.currency), amount_minor: void 0, method: "Card" }));
}
async function cleanupPending(env) {
  await env.DB.prepare("DELETE FROM subscriptions WHERE status = 'pending' AND created_at < ?").bind(new Date(Date.now() - 2 * 864e5).toISOString()).run();
}

// src/media.js
var MAX_BYTES = 3 * 1024 * 1024;
var TYPES = { jpg: "image/jpeg", png: "image/png", webp: "image/webp" };
function sniff(b) {
  if (b[0] === 255 && b[1] === 216 && b[2] === 255) return "jpg";
  if (b[0] === 137 && b[1] === 80 && b[2] === 78 && b[3] === 71) return "png";
  if (b[0] === 82 && b[1] === 73 && b[2] === 70 && b[3] === 70 && b[8] === 87 && b[9] === 69 && b[10] === 66 && b[11] === 80) return "webp";
  return null;
}
// Length of an MP4/MOV from its movie header (mvhd): duration / timescale. Phones put it at the start or the end of the file.
function videoSeconds(b) {
  for (let i = 4; i + 32 < b.length; i++) {
    if (b[i] !== 0x6d || b[i + 1] !== 0x76 || b[i + 2] !== 0x68 || b[i + 3] !== 0x64) continue; // "mvhd"
    const dv = new DataView(b.buffer, b.byteOffset + i + 4);
    const v = dv.getUint8(0);
    if (v === 0) { const ts = dv.getUint32(12), d = dv.getUint32(16); if (ts) return d / ts; }
    else if (v === 1 && i + 40 < b.length) { const ts = dv.getUint32(20), d = dv.getUint32(24) * 4294967296 + dv.getUint32(28); if (ts) return d / ts; }
  }
  return null;
}
async function uploadVideo(env, request, u) {
  await rateLimit(env, `video:${u.id}`, 20, 36e5);
  const len = parseInt(request.headers.get("Content-Length") || "0", 10);
  const tooBig = "That video is too large (max 20 MB). Record a shorter or lower-quality clip.";
  if (len > MAX_VIDEO_BYTES) throw bad(tooBig);
  const buf = new Uint8Array(await request.arrayBuffer());
  if (!buf.length) throw bad("No video received.");
  if (buf.length > MAX_VIDEO_BYTES) throw bad(tooBig);
  // MP4 and MOV both start with an "ftyp" box
  if (!(buf[4] === 0x66 && buf[5] === 0x74 && buf[6] === 0x79 && buf[7] === 0x70)) throw bad("Use an MP4 or MOV video (the normal phone camera format).");
  const brand = String.fromCharCode(buf[8], buf[9], buf[10], buf[11]);
  const ext = brand === "qt  " ? "mov" : "mp4";
  const secs = videoSeconds(buf);
  if (secs == null) throw bad("We couldn't read this video's length. Try recording it again with your phone camera.");
  if (secs > MAX_VIDEO_SECONDS + 0.5) throw bad(`Videos can be up to ${MAX_VIDEO_SECONDS} seconds. This one is ${Math.round(secs)} seconds — trim it and try again.`);
  const key = `v/${newId()}.${ext}`;
  await env.MEDIA.put(key, buf, { httpMetadata: { contentType: VIDEO_TYPES[ext] } });
  await env.DB.prepare("INSERT INTO media (key, user_id, kind, bytes) VALUES (?,?,?,?)").bind(key, u.id, "post", buf.length).run();
  return json({ key, seconds: Math.round(secs * 10) / 10 });
}
async function upload(env, request) {
  const u = await requireUser(env, request);
  if (!env.MEDIA) throw new HttpError(503, "Photo uploads are not set up yet.", "media_off");
  const kindParam = new URL(request.url).searchParams.get("kind");
  if (kindParam === "video") return uploadVideo(env, request, u);
  const kind = kindParam === "avatar" ? "avatar" : "post";
  const prefix = kindParam === "avatar" ? "a" : kindParam === "locked" ? "l" : "p";
  await rateLimit(env, `media:${u.id}`, 60, 36e5);
  const len = parseInt(request.headers.get("Content-Length") || "0", 10);
  if (len > MAX_BYTES) throw bad("That photo is too large (max 3 MB).");
  const buf = new Uint8Array(await request.arrayBuffer());
  if (!buf.length) throw bad("No photo received.");
  if (buf.length > MAX_BYTES) throw bad("That photo is too large (max 3 MB).");
  const ext = sniff(buf);
  if (!ext) throw bad("Use a JPG, PNG or WebP photo.");
  const key = `${prefix}/${newId()}.${ext}`;
  await env.MEDIA.put(key, buf, { httpMetadata: { contentType: TYPES[ext] } });
  await env.DB.prepare("INSERT INTO media (key, user_id, kind, bytes) VALUES (?,?,?,?)").bind(key, u.id, kind, buf.length).run();
  return json({ key, url: prefix === "l" ? `/api/posts/preview/${key.slice(2)}` : mediaUrl(key) });
}
async function serve(env, request, key) {
  if (!env.MEDIA || !MEDIA_KEY_RE.test(key)) throw notFound();
  const etag = request.headers.get("If-None-Match");
  const obj = await mediaGet(env, key);
  if (!obj) throw notFound();
  const headers = {
    "Content-Type": TYPES[key.split(".").pop()],
    "Cache-Control": "public, max-age=31536000, immutable",
    "ETag": obj.httpEtag,
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; sandbox"
  };
  if (etag && etag === obj.httpEtag) return new Response(null, { status: 304, headers });
  return new Response(obj.body, { headers });
}
async function ownedKey(env, userId, key, kind, re = MEDIA_KEY_RE) {
  if (key === null || key === "") return null;
  if (typeof key !== "string" || !re.test(key)) throw bad("Invalid photo");
  const row = await env.DB.prepare("SELECT 1 FROM media WHERE key = ? AND user_id = ? AND kind = ?").bind(key, userId, kind).first();
  if (!row) throw bad("Photo not found. Please upload it again.");
  return key;
}

// src/fans.js
// Subscriber-only posts: a seller's fans who pay for any of the seller's subscription plans see every locked post.
// Locked photos live under l/ keys, which /api/media never serves; they go out only through /api/posts/<id>/photo.
var postImage = (i) => i.image_key && POST_KEY_RE.test(i.image_key) ? `/api/posts/${i.id}/photo` : mediaUrl(i.image_key);
var FAN_SQL = `SELECT DISTINCT s.owner_id FROM subscriptions s
  WHERE s.owner_id IN (SELECT value FROM json_each(?1))
    AND EXISTS (SELECT 1 FROM items pi WHERE pi.id = s.item_id AND pi.profile_plan = 1)
    AND (s.payer_user_id = ?2 OR (?3 = 1 AND s.payer_email = ?4 COLLATE NOCASE))
    AND (s.status IN ('active','past_due') OR (s.status = 'cancelled' AND EXISTS (
      SELECT 1 FROM transactions t WHERE t.subscription_id = s.id AND t.status = 'succeeded'
        AND t.created_at > strftime('%Y-%m-%dT%H:%M:%fZ','now', '-' || (CASE s.cycle WHEN 'WEEKLY' THEN 7 WHEN 'QUARTERLY' THEN 92 WHEN 'ANNUALLY' THEN 366 ELSE 31 END) || ' days'))))`;
// Which of these sellers the viewer may see locked posts from (themselves always)
async function fanOf(env, viewer, ownerIds) {
  const ok = new Set();
  if (!viewer) return ok;
  const ids = [...new Set(ownerIds)].filter((id) => id && id !== viewer.id);
  if (ownerIds.includes(viewer.id)) ok.add(viewer.id);
  if (!ids.length) return ok;
  const { results } = await env.DB.prepare(FAN_SQL).bind(JSON.stringify(ids), viewer.id, viewer.email_verified ? 1 : 0, viewer.email || "").all();
  for (const r of results) ok.add(r.owner_id);
  return ok;
}
var lockedView = (v) => ({ ...v, name: "Subscribers-only post", description: null, image: null, video: null, locked: true, likes: v.likes, comments: v.comments });
// Hide locked posts from viewers who are not subscribed; ownerOf(view) gives the seller's id
async function gateItems(env, viewer, views, ownerOf) {
  if (!views.some((v) => v.fans_only)) return views;
  const ok = await fanOf(env, viewer, views.filter((v) => v.fans_only).map(ownerOf));
  return views.map((v) => v.fans_only && !ok.has(ownerOf(v)) ? lockedView(v) : v);
}
// owner.subscribed on posts whose seller has plans, so the feed can hide the Subscribe button for fans
async function markSubscribed(env, viewer, views) {
  if (!viewer) return views;
  const ids = views.filter((v) => v.owner && v.owner.plans).map((v) => v.owner.id);
  if (!ids.length) return views;
  const ok = await fanOf(env, viewer, ids);
  return views.map((v) => v.owner && ok.has(v.owner.id) ? { ...v, owner: { ...v.owner, subscribed: true } } : v);
}
async function canSeeItem(env, viewer, item) {
  if (!item.fans_only) return true;
  return (await fanOf(env, viewer, [item.user_id])).has(item.user_id);
}
// The seller's plans, for the "Subscribe to see" buttons
async function plansOf(env, ownerId) {
  const { results } = await env.DB.prepare(
    "SELECT * FROM items WHERE user_id = ? AND type = 'sub' AND profile_plan = 1 AND deleted_at IS NULL AND hidden = 0 ORDER BY created_at DESC LIMIT 1"
  ).bind(ownerId).all();
  return results.map((i) => ({ id: i.id, name: i.name, description: i.description, amount: toMajor(i.amount_minor, i.currency), currency: i.currency, cycle: i.cycle, profile_plan: !!i.profile_plan }));
}
var PHOTO_HEADERS = (type, etag, priv) => ({
  "Content-Type": type,
  "Cache-Control": priv ? "private, max-age=600" : "public, max-age=86400",
  ...priv ? { "Vary": "Cookie" } : {},
  "ETag": etag,
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy": "default-src 'none'; sandbox"
});
async function postPhoto(env, request, id) {
  if (!env.MEDIA) throw notFound();
  const i = await env.DB.prepare(
    `SELECT i.id, i.user_id, i.image_key, i.fans_only FROM items i JOIN users u ON u.id = i.user_id
     WHERE i.id = ? AND i.deleted_at IS NULL AND u.suspended = 0 AND u.deleted_at IS NULL`
  ).bind(String(id).slice(0, 64)).first();
  if (!i || !i.image_key || !POST_KEY_RE.test(i.image_key)) throw notFound();
  if (i.fans_only) {
    const v = await getSessionUser(env, request);
    if (!isAdmin(env, v) && !await canSeeItem(env, v, i)) throw forbidden("Subscribe to see this post");
  }
  return sendPhoto(env, request, i.image_key, !!i.fans_only);
}
// A post's video; locked posts only for subscribers. Supports Range requests, which phones need to play video.
async function postVideo(env, request, id) {
  if (!env.MEDIA) throw notFound();
  const i = await env.DB.prepare(
    `SELECT i.id, i.user_id, i.video, i.fans_only FROM items i JOIN users u ON u.id = i.user_id
     WHERE i.id = ? AND i.deleted_at IS NULL AND u.suspended = 0 AND u.deleted_at IS NULL`
  ).bind(String(id).slice(0, 64)).first();
  if (!i || !i.video || !VIDEO_KEY_RE.test(i.video)) throw notFound();
  if (i.fans_only) {
    const v = await getSessionUser(env, request);
    if (!isAdmin(env, v) && !await canSeeItem(env, v, i)) throw forbidden("Subscribe to see this post");
  }
  const head = await env.MEDIA.head(i.video);
  if (!head) throw notFound();
  const size = head.size;
  const headers = {
    "Content-Type": VIDEO_TYPES[i.video.split(".").pop()],
    "Accept-Ranges": "bytes",
    "Cache-Control": i.fans_only ? "private, max-age=600" : "public, max-age=86400",
    ...i.fans_only ? { "Vary": "Cookie" } : {},
    "ETag": head.httpEtag,
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; sandbox"
  };
  const m = /^bytes=(\d*)-(\d*)$/.exec(request.headers.get("Range") || "");
  if (m && (m[1] || m[2])) {
    let start = m[1] ? parseInt(m[1], 10) : Math.max(0, size - parseInt(m[2], 10));
    let end = m[1] && m[2] ? Math.min(parseInt(m[2], 10), size - 1) : size - 1;
    if (start >= size || start > end) return new Response(null, { status: 416, headers: { ...headers, "Content-Range": `bytes */${size}` } });
    const obj = await env.MEDIA.get(i.video, { range: { offset: start, length: end - start + 1 } });
    if (!obj) throw notFound();
    return new Response(request.method === "HEAD" ? null : obj.body, { status: 206, headers: { ...headers, "Content-Range": `bytes ${start}-${end}/${size}`, "Content-Length": String(end - start + 1) } });
  }
  if (request.method === "HEAD") return new Response(null, { headers: { ...headers, "Content-Length": String(size) } });
  const obj = await env.MEDIA.get(i.video);
  if (!obj) throw notFound();
  return new Response(obj.body, { headers: { ...headers, "Content-Length": String(size) } });
}
// The uploader's own preview of a photo before the post is saved
async function previewPhoto(env, request, rest) {
  const u = await requireUser(env, request);
  const key = "l/" + rest;
  if (!POST_KEY_RE.test(key)) throw notFound();
  const row = await env.DB.prepare("SELECT 1 FROM media WHERE key = ? AND user_id = ?").bind(key, u.id).first();
  if (!row) throw notFound();
  return sendPhoto(env, request, key, true);
}
async function sendPhoto(env, request, key, priv) {
  const obj = await mediaGet(env, key);
  if (!obj) throw notFound();
  const headers = PHOTO_HEADERS(TYPES[key.split(".").pop()], obj.httpEtag, priv);
  if (request.headers.get("If-None-Match") === obj.httpEtag) return new Response(null, { status: 304, headers });
  return new Response(request.method === "HEAD" ? null : obj.body, { headers });
}

// src/kyc.js
// Identity verification with Stripe Identity (ID document + live selfie), required before the first withdrawal.
// Stripe keeps the documents; GalaxyVy stores only the result. Set KYC_REQUIRED = "0" to switch the requirement off.
var kycRequired = (env) => env.KYC_REQUIRED !== "0";
var kycView = (u) => ({ status: u.kyc_status || "none", verified_at: u.kyc_verified_at || null, error: u.kyc_error || null });
var KYC_ERRORS = {
  consent_declined: "You declined the verification.",
  under_supported_age: "You must be an adult to withdraw.",
  country_not_supported: "Documents from this country can't be checked automatically. Contact support.",
  document_expired: "The document has expired. Use a valid one.",
  document_unverified_other: "The document couldn't be verified. Try again with a clear photo.",
  document_type_not_supported: "That type of document isn't accepted. Use a passport, ID card or driving licence.",
  selfie_document_missing_photo: "The document has no photo of you. Use one with your photo.",
  selfie_face_mismatch: "The selfie didn't match the photo on the document.",
  selfie_unverified_other: "The selfie couldn't be verified. Try again in good light.",
  selfie_manipulated: "The selfie couldn't be verified. Try again."
};
async function applyKyc(env, userId, vs) {
  if (!userId || !vs || !vs.id) return;
  let status = null, err = null;
  if (vs.status === "verified") status = "verified";
  else if (vs.status === "processing") status = "processing";
  else if (vs.status === "requires_input") {
    const code = vs.last_error?.code;
    status = code ? "failed" : "pending";
    err = code ? KYC_ERRORS[code] || vs.last_error?.reason || "Verification didn't pass. Please try again." : null;
  } else if (vs.status === "canceled") { status = "failed"; err = "Verification was cancelled. Please start again."; }
  if (!status) return;
  // Never downgrade a verified account; ignore events for an older session
  await env.DB.prepare(
    `UPDATE users SET kyc_status = ?1, kyc_error = ?2,
       kyc_verified_at = CASE WHEN ?1 = 'verified' THEN COALESCE(kyc_verified_at, ?3) ELSE kyc_verified_at END
     WHERE id = ?4 AND COALESCE(kyc_status, '') != 'verified' AND (kyc_session_id = ?5 OR ?1 = 'verified')`
  ).bind(status, err, nowIso(), userId, vs.id).run();
}
async function kycStart(env, request) {
  const u = await requireUser(env, request);
  if (u.kyc_status === "verified") return json({ kyc: kycView(u) });
  if (!u.email_verified) throw forbidden("Confirm your email address first. Check your inbox for the link.");
  await rateLimit(env, `kyc:${u.id}`, 6, 864e5);
  if (u.kyc_session_id && u.kyc_status !== "failed") {
    const old = await stripe(env, `/v1/identity/verification_sessions/${u.kyc_session_id}`);
    if (old.ok && old.data.status === "processing") { await applyKyc(env, u.id, old.data); return json({ kyc: { status: "processing" } }); }
    if (old.ok && old.data.status === "verified") { await applyKyc(env, u.id, old.data); return json({ kyc: { status: "verified" } }); }
    if (old.ok && old.data.status === "requires_input") await stripe(env, `/v1/identity/verification_sessions/${u.kyc_session_id}/cancel`, { method: "POST" }).catch(() => null);
  }
  const r = await stripe(env, "/v1/identity/verification_sessions", {
    method: "POST",
    form: {
      type: "document",
      "options[document][require_matching_selfie]": "true",
      "options[document][require_live_capture]": "true",
      "options[document][allowed_types][0]": "passport",
      "options[document][allowed_types][1]": "id_card",
      "options[document][allowed_types][2]": "driving_license",
      "metadata[user_id]": u.id,
      return_url: `${appUrl(env, request)}/?kyc=done`
    }
  });
  if (!r.ok || !r.data?.url) {
    console.error("stripe identity", r.status, JSON.stringify(r.data?.error || r.data));
    // Kept for the admin to read (Stripe's message only, never keys)
    await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('kyc_last_error', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
      .bind(`${nowIso()} ${r.status} ${String(r.data?.error?.code || "")} ${String(r.data?.error?.message || "").slice(0, 400)}`).run().catch(() => {});
    // Admins see Stripe's own message, to fix the setup
    const why = isAdmin(env, u) && r.data?.error?.message ? ` (Stripe: ${r.data.error.message})` : "";
    throw new HttpError(503, "Identity verification isn't available right now. Please try again later or contact support." + why, "kyc_unavailable");
  }
  await env.DB.prepare("UPDATE users SET kyc_session_id = ?, kyc_status = 'pending', kyc_error = NULL WHERE id = ?").bind(r.data.id, u.id).run();
  return json({ url: r.data.url });
}
// GET /api/kyc — current status; asks Stripe directly so it works even before the webhook arrives
async function kycStatus(env, request) {
  const u = await requireUser(env, request);
  if (u.kyc_session_id && u.kyc_status !== "verified") {
    const r = await stripe(env, `/v1/identity/verification_sessions/${u.kyc_session_id}`).catch(() => null);
    if (r?.ok) await applyKyc(env, u.id, r.data);
  }
  const fresh = await env.DB.prepare("SELECT kyc_status, kyc_verified_at, kyc_error FROM users WHERE id = ?").bind(u.id).first();
  return json({ kyc: kycView(fresh), required: kycRequired(env) });
}
async function stripeKycEvent(env, event) {
  if (!String(event?.type || "").startsWith("identity.verification_session.")) return false;
  const vs = event.data?.object;
  await applyKyc(env, vs?.metadata?.user_id, vs);
  return true;
}
async function adminSetKyc(env, request, id) {
  const admin = await requireAdmin(env, request);
  const b = await readJson(request);
  const verified = !!b.verified;
  const r = await env.DB.prepare(
    verified ? "UPDATE users SET kyc_status = 'verified', kyc_verified_at = ?, kyc_error = NULL WHERE id = ? AND deleted_at IS NULL"
             : "UPDATE users SET kyc_status = NULL, kyc_verified_at = NULL, kyc_error = NULL, kyc_session_id = NULL WHERE id = ? AND deleted_at IS NULL"
  ).bind(...verified ? [nowIso(), id] : [id]).run();
  if (!r.meta.changes) throw notFound("User not found");
  await audit(env, admin.id, verified ? "kyc_manual_verify" : "kyc_reset", id, {});
  return json({ ok: true });
}

// src/connect.js
// Automatic payouts with Stripe Connect (Express). Sellers in supported countries connect a Stripe account once;
// every few minutes their available balance is transferred to it, and Stripe pays their bank on its own schedule.
// Everyone else keeps using the Withdraw form (bank transfer, approved by the admin).
var CONNECT_COUNTRIES = {
  US: "United States", GB: "United Kingdom", CA: "Canada", CH: "Switzerland",
  AT: "Austria", BE: "Belgium", BG: "Bulgaria", HR: "Croatia", CY: "Cyprus", CZ: "Czech Republic", DK: "Denmark",
  EE: "Estonia", FI: "Finland", FR: "France", DE: "Germany", GR: "Greece", HU: "Hungary", IE: "Ireland", IT: "Italy",
  LV: "Latvia", LI: "Liechtenstein", LT: "Lithuania", LU: "Luxembourg", MT: "Malta", NL: "Netherlands", NO: "Norway",
  PL: "Poland", PT: "Portugal", RO: "Romania", SK: "Slovakia", SI: "Slovenia", ES: "Spain", SE: "Sweden", IS: "Iceland"
};
var connectOn = (env) => env.CONNECT_ENABLED === "1";
// With Connect on, every card payment goes straight to the creator's own Stripe account (a destination charge);
// GalaxyVy's fee is taken as an application fee. Creators who haven't finished Stripe setup can't take payments.
async function sellerDest(env, ownerId) {
  if (!connectOn(env)) return null;
  let u = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(ownerId).first();
  // Countries Stripe can't pay out to: the sale is collected by GalaxyVy and paid out by bank transfer
  if (u && u.payout_mode === "manual" && !u.stripe_account_id) return null;
  if (u && u.stripe_account_id && !u.stripe_payouts_ready) u = await syncConnect(env, u);
  // Not on Stripe yet: GalaxyVy collects the sale into the seller's balance, paid out by bank withdrawal
  if (u && u.stripe_account_id && u.stripe_payouts_ready) return u.stripe_account_id;
  if (u && u.payout_mode === "manual_rejected") throw bad("This seller can't take payments right now.", "seller_not_ready");
  return null;
}
// Every seller can take payments: Stripe-ready sellers are paid by Stripe, everyone else through their GalaxyVy balance
var canSell = (env, u) => !(u && u.payout_mode === "manual_rejected" && !(u.stripe_account_id && u.stripe_payouts_ready));
// "My country isn't listed": sell anyway, get paid by bank transfer from the Withdraw page
async function connectManual(env, request, ctx) {
  const u = await requireUser(env, request);
  if (!connectOn(env)) throw bad("Not needed right now");
  if (!u.email_verified) throw forbidden("Confirm your email address first. Check your inbox for the link.");
  if (u.stripe_account_id) throw bad("You've already started Stripe setup. Finish it there instead.", "has_stripe");
  const b = await readJson(request);
  const country = String(b.country || "").toUpperCase();
  if (!/^[A-Z]{2}$/.test(country)) throw bad("Choose your country");
  if (CONNECT_COUNTRIES[country]) throw bad("Stripe supports your country, so please set up payouts with Stripe.", "use_stripe");
  if (u.payout_mode === "manual") throw bad("You're already approved for bank transfer payouts.");
  if (u.payout_mode === "manual_rejected") throw bad("Bank transfer payouts aren't available for your account. Contact support@galaxyvy.com.", "payout_rejected");
  await rateLimit(env, `payout-req:${u.id}`, 3, 864e5);
  const note = str(b.note, { max: 500, field: "Message" }) || null;
  // Approved automatically; the admin is told and can revoke it in Admin → Sellers
  await env.DB.prepare("UPDATE users SET payout_mode = 'manual', payout_country = ?, payout_note = ?, payout_requested_at = ? WHERE id = ?").bind(country, note, nowIso(), u.id).run();
  await audit(env, u.id, "payout_manual_auto_approve", u.id, { country });
  const app = (env.APP_URL || "").replace(/\/$/, "");
  ctx.waitUntil(notifyAdmin(env, "New bank-transfer seller (approved automatically)", [
    `${u.business_name || u.full_name} <${u.email}> can now sell from ${country}.`,
    note ? `Their message: ${note}` : "",
    `To revoke, open Admin \u2192 Sellers \u2192 Approved: ${app}/`
  ].filter(Boolean)));
  ctx.waitUntil(sendEmail(env, {
    to: u.email,
    subject: "You can start selling on GalaxyVy",
    text: `You're all set — your payment links can take payments now. Your sales collect on GalaxyVy; after the payment hold, withdraw them by bank transfer from the Withdraw page.\n\n${app}/`
  }));
  return json({ ok: true, status: "approved" });
}
// Admin: approve or reject a bank-transfer seller request
async function listSellerRequests(env, request) {
  await requireAdmin(env, request);
  const st = new URL(request.url).searchParams.get("status") || "pending";
  const mode = { pending: "manual_pending", approved: "manual", rejected: "manual_rejected" }[st] || "manual_pending";
  const { results } = await env.DB.prepare(
    `SELECT u.id, u.full_name, u.business_name, u.email, u.username, u.ref_code, u.created_at, u.payout_country, u.payout_note,
            u.payout_requested_at, u.kyc_status, u.suspended,
            (SELECT COUNT(*) FROM items WHERE user_id = u.id AND deleted_at IS NULL) AS items,
            (SELECT COUNT(*) FROM follows WHERE following_id = u.id) AS followers,
            (SELECT COUNT(*) FROM reports WHERE owner_id = u.id) AS reports
       FROM users u WHERE u.payout_mode = ? AND u.deleted_at IS NULL ORDER BY u.payout_requested_at ${st === "pending" ? "ASC" : "DESC"} LIMIT 200`
  ).bind(mode).all();
  const pending = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE payout_mode = 'manual_pending' AND deleted_at IS NULL").first();
  return json({ pending_count: pending.n, sellers: results });
}
async function decideSellerRequest(env, request, id, ctx) {
  const admin = await requireAdmin(env, request);
  const b = await readJson(request);
  const approve = b.action === "approve";
  if (!approve && b.action !== "reject") throw bad("Unknown action");
  const reason = str(b.reason, { max: 300, field: "Reason" }) || null;
  const r = await env.DB.prepare(`UPDATE users SET payout_mode = ? WHERE id = ? AND payout_mode IN ('manual_pending', ${approve ? "'manual_rejected'" : "'manual'"})`)
    .bind(approve ? "manual" : "manual_rejected", id).run();
  if (!r.meta.changes) throw bad("This request was already handled. Refresh the list.");
  await audit(env, admin.id, approve ? "payout_manual_approve" : "payout_manual_reject", id, { reason });
  const u = await env.DB.prepare("SELECT email, full_name FROM users WHERE id = ?").bind(id).first();
  if (u?.email) ctx.waitUntil(sendEmail(env, {
    to: u.email,
    subject: approve ? "You can start selling on GalaxyVy" : "Your GalaxyVy seller request",
    text: approve
      ? `Good news — your request was approved. Your payment links can take payments now. Your sales collect on GalaxyVy; after the payment hold, withdraw them by bank transfer from the Withdraw page.\n\n${(env.APP_URL || "").replace(/\/$/, "")}/`
      : `Sorry, we couldn't approve your request to sell right now.${reason ? `\n\nReason: ${reason}` : ""}\n\nYou can still post, follow creators and buy. Reply to this email if you have questions.`
  }));
  return json({ ok: true, status: approve ? "approved" : "rejected" });
}
// Instant Payouts: a Stripe seller sends their Stripe balance to their bank/debit card within minutes (Stripe charges a fee)
async function instantBalance(env, u) {
  if (!u.stripe_account_id || !u.stripe_payouts_ready) throw bad("Connect Stripe first to use instant payouts.", "no_stripe");
  const r = await stripe(env, "/v1/balance", { account: u.stripe_account_id });
  if (!r.ok) throw new HttpError(502, "Couldn't read your Stripe balance. Try again in a minute.", "stripe_balance");
  const list = (r.data.instant_available || []).map((b) => {
    const net = Array.isArray(b.net_available) && b.net_available.length ? b.net_available.reduce((a, x) => a + (x.amount || 0), 0) : b.amount;
    return { currency: String(b.currency).toUpperCase(), amount_minor: Math.min(b.amount, net) };
  }).filter((b) => b.amount_minor > 0);
  const pending = (r.data.available || []).map((b) => ({ currency: String(b.currency).toUpperCase(), amount_minor: b.amount })).filter((b) => b.amount_minor > 0);
  return { instant: list, available: pending };
}
async function instantPayoutInfo(env, request) {
  const u = await requireUser(env, request);
  if (!u.stripe_account_id || !u.stripe_payouts_ready) return json({ supported: false });
  const b = await instantBalance(env, u).catch((e) => ({ error: e.message }));
  if (b.error) return json({ supported: true, error: b.error, instant: [], available: [] });
  return json({ supported: true, instant: b.instant.map((x) => ({ ...x, amount: toMajor(x.amount_minor, x.currency) })), available: b.available.map((x) => ({ ...x, amount: toMajor(x.amount_minor, x.currency) })) });
}
async function instantPayout(env, request) {
  const u = await requireUser(env, request);
  await rateLimit(env, `instpay:${u.id}`, 5, 36e5);
  const body = await readJson(request);
  const cur = String(body.currency || "").toUpperCase();
  const { instant } = await instantBalance(env, u);
  const pick = instant.find((x) => x.currency === cur) || (instant.length === 1 && !cur ? instant[0] : null);
  if (!pick) throw bad("Nothing is available for an instant payout right now.", "no_instant");
  const r = await stripe(env, "/v1/payouts", {
    method: "POST", account: u.stripe_account_id,
    idempotencyKey: `instpay-${u.id}-${pick.currency}-${pick.amount_minor}-${Math.floor(Date.now() / 6e4)}`,
    form: { amount: String(pick.amount_minor), currency: pick.currency.toLowerCase(), method: "instant", "metadata[source]": "galaxyvy_instant" }
  });
  if (!r.ok) throw bad("Stripe couldn't send an instant payout: " + String(r.data?.error?.message || r.status).slice(0, 200), "instant_failed");
  await audit(env, u.id, "instant_payout", r.data.id, { amount: pick.amount_minor, currency: pick.currency });
  return json({ ok: true, amount: toMajor(pick.amount_minor, pick.currency), currency: pick.currency, arrival: r.data.arrival_date || null, fee_note: "Stripe's instant payout fee is taken from the amount." });
}
var minAutoPayout = (env, currency) => toMinor(parseFloat(env.MIN_AUTO_PAYOUT || "10") * curScale(currency), currency);
var connectView = (env, u) => ({
  enabled: connectOn(env),
  required: connectOn(env),
  can_sell: canSell(env, u),
  manual: ["manual", "manual_pending", "manual_rejected"].includes(u.payout_mode) && !u.stripe_account_id
    ? { country: u.payout_country, status: { manual: "approved", manual_pending: "pending", manual_rejected: "rejected" }[u.payout_mode] } : null,
  countries: CONNECT_COUNTRIES,
  account: u.stripe_account_id ? {
    country: u.stripe_account_country,
    ready: !!u.stripe_payouts_ready,
    auto: !!u.auto_payout,
    error: u.auto_payout_error || null
  } : null,
  min: parseFloat(env.MIN_AUTO_PAYOUT || "10")
});
// Ready = Stripe lets us transfer to it and it can be paid out to a bank
async function syncConnect(env, u) {
  if (!u.stripe_account_id) return u;
  const r = await stripe(env, `/v1/accounts/${u.stripe_account_id}`);
  if (!r.ok) return u;
  const a = r.data;
  const ready = a.capabilities?.transfers === "active" && a.payouts_enabled ? 1 : 0;
  if (ready !== u.stripe_payouts_ready || a.country !== u.stripe_account_country) {
    await env.DB.prepare("UPDATE users SET stripe_payouts_ready = ?, stripe_account_country = ? WHERE id = ?").bind(ready, a.country, u.id).run();
    u = { ...u, stripe_payouts_ready: ready, stripe_account_country: a.country };
  }
  return u;
}
async function connectStatus(env, request) {
  let u = await requireUser(env, request);
  if (connectOn(env)) u = await syncConnect(env, u);
  return json({ connect: connectView(env, u) });
}
async function connectStart(env, request) {
  const u = await requireUser(env, request);
  // Admins can try it while it's switched off, to check the Stripe setup
  if (!connectOn(env) && !isAdmin(env, u)) throw new HttpError(503, "Automatic payouts aren't available yet.", "connect_off");
  if (!u.email_verified) throw forbidden("Confirm your email address first. Check your inbox for the link.");
  await rateLimit(env, `connect:${u.id}`, 10, 864e5);
  const b = await readJson(request);
  const base2 = appUrl(env, request);
  let acct = u.stripe_account_id;
  if (!acct) {
    const country = String(b.country || "").toUpperCase();
    if (!CONNECT_COUNTRIES[country]) throw bad(connectOn(env) ? "For that country, choose “My country isn't listed” to get paid by bank transfer instead." : "Automatic payouts aren't available in that country. Use bank transfer below.", "country_unsupported");
    const r = await stripe(env, "/v1/accounts", {
      method: "POST",
      idempotencyKey: `connect-${u.id}-${country}`,
      form: {
        type: "express",
        country,
        email: u.email,
        "capabilities[transfers][requested]": "true",
        "capabilities[card_payments][requested]": "true",
        "business_profile[url]": `${base2}/${u.username || ""}`.replace(/\/$/, ""),
        "business_profile[product_description]": "Sells products and services to buyers through GalaxyVy payment links",
        "metadata[user_id]": u.id
      }
    });
    if (!r.ok) {
      console.error("stripe connect create", r.status, JSON.stringify(r.data?.error));
      await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('connect_last_error', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(`${nowIso()} ${r.status} ${String(r.data?.error?.code || "")} ${String(r.data?.error?.message || "").slice(0, 400)}`).run().catch(() => {});
      throw new HttpError(503, "Automatic payouts can't be set up right now. Please try again later or contact support.", "connect_unavailable");
    }
    acct = r.data.id;
    await env.DB.prepare("UPDATE users SET stripe_account_id = ?, stripe_account_country = ?, stripe_payouts_ready = 0, auto_payout = 1 WHERE id = ? AND stripe_account_id IS NULL")
      .bind(acct, country, u.id).run();
  }
  const link = await stripe(env, "/v1/account_links", {
    method: "POST",
    form: { account: acct, type: "account_onboarding", refresh_url: `${base2}/?connect=refresh`, return_url: `${base2}/?connect=done` }
  });
  if (!link.ok || !link.data?.url) {
    console.error("stripe account link", link.status, JSON.stringify(link.data?.error));
    throw new HttpError(503, "Automatic payouts can't be set up right now. Please try again later or contact support.", "connect_unavailable");
  }
  return json({ url: link.data.url });
}
// The seller's own Stripe Express dashboard (bank account, payout history)
async function connectDashboard(env, request) {
  const u = await requireUser(env, request);
  if (!u.stripe_account_id) throw notFound("Set up automatic payouts first");
  const r = await stripe(env, `/v1/accounts/${u.stripe_account_id}/login_links`, { method: "POST" });
  if (!r.ok || !r.data?.url) throw new HttpError(503, "Couldn't open your Stripe dashboard. Finish setting up payouts first.", "connect_unavailable");
  return json({ url: r.data.url });
}
async function connectSettings(env, request) {
  const u = await requireUser(env, request);
  const b = await readJson(request);
  await env.DB.prepare("UPDATE users SET auto_payout = ?, auto_payout_error = NULL WHERE id = ?").bind(b.auto ? 1 : 0, u.id).run();
  return json({ ok: true, auto: !!b.auto });
}
// Cron: move each ready seller's available balance to their Stripe account
async function autoPayouts(env, ctx) {
  if (!connectOn(env) || !env.STRIPE_SECRET_KEY) return;
  const dayAgo = new Date(Date.now() - 864e5).toISOString();
  const { results: sellers } = await env.DB.prepare(
    `SELECT * FROM users WHERE stripe_account_id IS NOT NULL AND stripe_payouts_ready = 1 AND auto_payout = 1
       AND suspended = 0 AND deleted_at IS NULL AND email_verified = 1
       AND (auto_payout_error_at IS NULL OR auto_payout_error_at < ?) LIMIT 50`
  ).bind(dayAgo).all();
  if (!sellers.length) return;
  const bal = await stripe(env, "/v1/balance");
  if (!bal.ok) { console.error("stripe balance", bal.status); return; }
  const platform = {};
  for (const x of bal.data.available || []) platform[x.currency.toUpperCase()] = x.amount;
  const now = nowIso();
  for (const u of sellers) {
    const { results } = await env.DB.prepare(AVAILABLE_SQL).bind(u.id, now).all();
    for (const row of results) {
      const cur = row.currency, amount = row.total;
      if (!(amount >= minAutoPayout(env, cur))) continue;
      // Wait until the platform's Stripe balance in this currency can cover it (settlement timing)
      if ((platform[cur] || 0) < amount) continue;
      const id = newId();
      const ins = await env.DB.prepare(
        `INSERT INTO withdrawals (id, user_id, currency, amount_minor, method, destination, country, notes, status, updated_at)
         SELECT ?1, ?2, ?3, ?4, 'Stripe', ?5, ?6, 'Automatic payout', 'approved', ?7
         WHERE (SELECT COALESCE(SUM(amount_minor), 0) FROM ledger WHERE user_id = ?2 AND currency = ?3 AND (available_at IS NULL OR available_at <= ?7))
             - (SELECT COALESCE(SUM(amount_minor), 0) FROM withdrawals WHERE user_id = ?2 AND currency = ?3 AND status != 'rejected') >= ?4`
      ).bind(id, u.id, cur, amount, u.stripe_account_id, u.stripe_account_country || "Stripe", now).run();
      if (!ins.meta.changes) continue;
      const t = await stripe(env, "/v1/transfers", {
        method: "POST",
        idempotencyKey: `wd-${id}`,
        form: { amount: String(amount), currency: cur.toLowerCase(), destination: u.stripe_account_id, "metadata[withdrawal_id]": id, "metadata[user_id]": u.id, description: "GalaxyVy payout" }
      });
      if (t.ok && t.data?.id) {
        platform[cur] -= amount;
        await env.DB.prepare("UPDATE withdrawals SET status = 'completed', payout_batch_id = ?, payout_status = 'SUCCESS', updated_at = ? WHERE id = ?").bind(t.data.id, nowIso(), id).run();
        ctx?.waitUntil?.(sendEmail(env, {
          to: u.email,
          subject: `Payout sent: ${money(amount, cur)}`,
          text: `We sent ${money(amount, cur)} to your Stripe account. Stripe pays it into your bank on your payout schedule (usually within a few business days).`
        }));
      } else {
        const msg = String(t.data?.error?.message || `Stripe error ${t.status}`).slice(0, 300);
        console.error("auto payout", u.id, msg);
        await env.DB.batch([
          env.DB.prepare("UPDATE withdrawals SET status = 'rejected', admin_note = ?, payout_status = 'FAILED', updated_at = ? WHERE id = ?").bind(`Automatic payout failed: ${msg}`, nowIso(), id),
          env.DB.prepare("UPDATE users SET auto_payout_error = ?, auto_payout_error_at = ? WHERE id = ?").bind(msg, nowIso(), u.id)
        ]);
        if (/capabilit|payouts|not enabled|restricted/i.test(msg)) await syncConnect(env, u);
      }
    }
  }
}

// src/move.js
// Storage move (vycheckout-media -> galaxyvy-media): reads fall back to the old bucket, and the cron copies
// anything still missing. Remove the MEDIA_OLD binding once the copy is done.
async function mediaGet(env, key) {
  const o = await env.MEDIA.get(key);
  if (o || !env.MEDIA_OLD) return o;
  return env.MEDIA_OLD.get(key);
}

// src/app.js
var CYCLES2 = ["WEEKLY", "MONTHLY", "QUARTERLY", "ANNUALLY"];
var MAX_ITEMS_PER_USER = 1e3;
var MAX_POSTS_PER_USER = 100;
function minWithdraw(env, method, currency) {
  const base2 = parseFloat(env.MIN_WITHDRAW_BANK || "100");
  return base2 * curScale(currency);
}
var itemView = (i) => ({
  id: i.id,
  type: i.type,
  name: i.name,
  description: i.description,
  note: i.note,
  amount: toMajor(i.amount_minor, i.currency),
  currency: i.currency,
  cycle: i.cycle,
  custom_amount: !!i.custom_amount,
  expires_at: i.expires_at,
  source: i.source,
  created_at: i.created_at,
  expired: !!(i.expires_at && new Date(i.expires_at) < /* @__PURE__ */ new Date()),
  image: postImage(i),
  video: i.video && VIDEO_KEY_RE.test(i.video) ? `/api/posts/${i.id}/video` : null,
  dropship: i.dropship_vid ? { countries: JSON.parse(i.dropship_countries || "[]").map((c) => ({ code: c, name: DS_COUNTRIES[c] || c })), days: i.dropship_days || null, options: dsVariants(i).length > 1 ? dsVariants(i).map((v) => ({ vid: v.vid, name: v.name, out: !!v.out })) : null, max_qty: DS_MAX_QTY } : null,
  is_post: !!i.is_post,
  profile_plan: !!i.profile_plan,
  hidden: !!i.hidden,
  is_private: i.type === "lnk" || !!i.is_private,
  stock: i.stock == null ? null : i.stock,
  sold_out: i.stock != null && i.stock <= 0,
  fans_only: !!i.fans_only,
  locked: false,
  ship_required: !!i.ship_required,
  ship_fee: toMajor(i.ship_fee_minor || 0, i.currency),
  has_file: !!i.file_key
});
var txnView = (t) => ({
  id: t.id,
  item_id: t.item_id,
  item_type: t.item_type,
  description: t.description,
  payer_name: t.payer_name,
  payer_email: t.payer_email,
  payer_note: t.payer_note,
  shipping: t.ship_json ? JSON.parse(t.ship_json) : null,
  shipping_fee: toMajor(t.ship_fee_minor || 0, t.currency),
  ship_status: t.ship_status,
  ship_carrier: t.ship_carrier,
  ship_tracking: t.ship_tracking,
  shipped_at: t.shipped_at,
  discount_code: t.discount_code || null,
  discount_amount: toMajor(t.discount_minor || 0, t.currency),
  has_download: !!t.download_token,
  currency: t.currency,
  gross_amount: toMajor(t.gross_minor, t.currency),
  fee_amount: toMajor(t.fee_minor, t.currency),
  net_amount: toMajor(t.net_minor, t.currency),
  refunded_amount: toMajor(t.refunded_minor, t.currency),
  payment_method: "Card",
  status: t.status,
  created_at: t.created_at
});
var wdView = (w) => ({
  id: w.id,
  currency: w.currency,
  amount: toMajor(w.amount_minor, w.currency),
  method: w.method,
  destination: w.destination,
  status: w.status,
  notes: w.notes,
  admin_note: w.admin_note,
  created_at: w.created_at,
  payout_status: w.payout_status
});
var sumsToMajor = (rows) => Object.fromEntries(rows.filter((r) => r.total).map((r) => [r.currency, toMajor(r.total, r.currency)]));
var AVAILABLE_SQL = `SELECT currency, SUM(amt) AS total FROM (
    SELECT currency, amount_minor AS amt FROM ledger WHERE user_id = ?1 AND (available_at IS NULL OR available_at <= ?2)
    UNION ALL
    SELECT currency, -amount_minor AS amt FROM withdrawals WHERE user_id = ?1 AND status != 'rejected'
  ) GROUP BY currency`;
var HELD_SQL = `SELECT currency, SUM(amount_minor) AS total, MIN(CASE WHEN available_at < '9999' THEN available_at END) AS next_release FROM ledger
  WHERE user_id = ?1 AND available_at > ?2 GROUP BY currency`;
async function balances(env, userId) {
  const now = nowIso();
  const [avail, held] = await env.DB.batch([
    env.DB.prepare(AVAILABLE_SQL).bind(userId, now),
    env.DB.prepare(HELD_SQL).bind(userId, now)
  ]);
  return { available: avail.results, held: held.results };
}
async function me(env, request) {
  const u = await getSessionUser(env, request);
  return json({ user: u ? selfView(env, u) : null });
}
async function dashboard(env, request) {
  const u = await requireUser(env, request);
  const monthStart = /* @__PURE__ */ new Date();
  monthStart.setUTCDate(1);
  monthStart.setUTCHours(0, 0, 0, 0);
  const q = (sql, ...args) => env.DB.prepare(sql).bind(...args);
  const now = nowIso();
  const [items, txns, wds, refs, bal, held, earned, refEarned, month, followers, key] = await env.DB.batch([
    q("SELECT * FROM items WHERE user_id = ? AND deleted_at IS NULL ORDER BY created_at DESC", u.id),
    q("SELECT * FROM transactions WHERE owner_id = ? ORDER BY created_at DESC LIMIT 500", u.id),
    q("SELECT * FROM withdrawals WHERE user_id = ? ORDER BY created_at DESC", u.id),
    q("SELECT full_name, business_name, created_at FROM users WHERE referrer_id = ? AND deleted_at IS NULL ORDER BY created_at DESC", u.id),
    q(AVAILABLE_SQL, u.id, now),
    q(HELD_SQL, u.id, now),
    q("SELECT currency, SUM(amount_minor) AS total FROM ledger WHERE user_id = ? AND kind IN ('sale','refund') GROUP BY currency", u.id),
    q("SELECT currency, SUM(amount_minor) AS total FROM ledger WHERE user_id = ? AND kind IN ('referral','referral_reversal') GROUP BY currency", u.id),
    q("SELECT currency, SUM(amount_minor) AS total FROM ledger WHERE user_id = ? AND kind IN ('sale','refund') AND created_at >= ? GROUP BY currency", u.id, monthStart.toISOString()),
    q("SELECT COUNT(*) AS n FROM follows WHERE following_id = ?", u.id),
    q("SELECT prefix, created_at, last_used_at FROM api_keys WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1", u.id)
  ]);
  const apiCounts = {
    cols: items.results.filter((i) => i.source === "api" && i.type === "col").length,
    lnks: items.results.filter((i) => i.source === "api" && i.type === "lnk").length
  };
  return json({
    user: selfView(env, u),
    items: items.results.map(itemView),
    transactions: txns.results.map(txnView),
    withdrawals: wds.results.map(wdView),
    referrals: refs.results,
    balances: sumsToMajor(bal.results),
    held: sumsToMajor(held.results),
    next_release: Object.fromEntries(held.results.filter((r) => r.total).map((r) => [r.currency, r.next_release])),
    hold_days: holdDaysFor(env, u),
    subscriptions: await listForOwner(env, u.id),
    earned: sumsToMajor(earned.results),
    ref_earned: sumsToMajor(refEarned.results),
    month: sumsToMajor(month.results),
    followers: followers.results[0]?.n || 0,
    api_key: key.results[0] || null,
    api_counts: apiCounts,
    webhook: { url: u.webhook_url, secret: u.webhook_secret }
  });
}
async function updateProfile(env, request) {
  const u = await requireUser(env, request);
  const b = await readJson(request);
  const business_name = str(b.business_name, { max: 80, field: "Business name" }) || u.business_name;
  const bio = str(b.bio, { max: 300, field: "Bio" }) || null;
  const avatar = str(b.avatar, { max: 16, field: "Avatar" }) || null;
  const avatar_key = b.avatar_key === void 0 ? u.avatar_key || null : await ownedKey(env, u.id, b.avatar_key, "avatar");
  const username = b.username === void 0 ? u.username || null : cleanUsername(b.username);
  try {
    await env.DB.prepare("UPDATE users SET business_name = ?, bio = ?, avatar = ?, avatar_key = ?, username = ? WHERE id = ?").bind(business_name, bio, avatar, avatar_key, username, u.id).run();
  } catch (e) {
    if (/UNIQUE/i.test(String(e?.message))) throw bad("That profile link is already taken. Try another.", "username_taken");
    throw e;
  }
  const plan = b.fan_plan !== void 0 ? await setFanPlan(env, u, b.fan_plan) : void 0;
  return json({ ok: true, avatar_url: mediaUrl(avatar_key), username, ...plan !== void 0 ? { fan_plan: plan } : {} });
}
// The profile's own subscription ("Subscribe" button), edited in Edit Profile.
// A price change starts a new plan; the old one is hidden so existing subscribers keep their price.
async function setFanPlan(env, u, fp) {
  const cur = await env.DB.prepare("SELECT * FROM items WHERE user_id = ? AND type = 'sub' AND profile_plan = 1 AND hidden = 0 AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 1").bind(u.id).first();
  const retire = (id) => env.DB.prepare("UPDATE items SET hidden = 1 WHERE id = ?").bind(id).run();
  if (!fp || !fp.enabled) {
    if (cur) await retire(cur.id);
    return null;
  }
  const currency = cleanCurrency(fp.currency || cur?.currency || "USD");
  const cycle = CYCLES2.includes(String(fp.cycle).toUpperCase()) ? String(fp.cycle).toUpperCase() : "MONTHLY";
  const amount = toMinor(fp.amount, currency);
  const description = str(fp.description, { max: 500, field: "Subscription description" }) || null;
  if (cur && cur.amount_minor === amount && cur.currency === currency && cur.cycle === cycle) {
    if ((cur.description || null) !== description) await env.DB.prepare("UPDATE items SET description = ? WHERE id = ?").bind(description, cur.id).run();
    return itemView({ ...cur, description });
  }
  const name = `${(u.business_name || u.full_name || "My").slice(0, 70)} subscription`;
  const item = await createItemFor(env, u.id, { type: "sub", name, amount: fp.amount, currency, cycle, description, profile_plan: true }, "web");
  if (cur) await retire(cur.id);
  return itemView(item);
}
async function createItemFor(env, userId, b, source) {
  await rateLimit(env, `items:${userId}`, 100, 36e5);
  const type = String(b.type || "");
  if (b.post) return createPost(env, userId, b);
  if (!["col", "sub", "lnk"].includes(type)) throw bad("Invalid item type");
  const name = str(b.name, { max: 100, required: true, field: "Name" });
  const currency = cleanCurrency(b.currency);
  const custom = !!b.custom_amount && type !== "sub";
  let amount = 0;
  if (!custom) {
    amount = toMinor(b.amount, currency);
    const min = minPaymentMinor(env, currency);
    const max = maxPaymentMinor(env, currency);
    if (amount < min) throw bad(`Minimum amount is ${toMajor(min, currency)} ${currency}`);
    if (amount > max) throw bad(`Maximum amount is ${toMajor(max, currency)} ${currency}`);
  }
  const cycle = type === "sub" ? CYCLES2.includes(String(b.cycle).toUpperCase()) ? String(b.cycle).toUpperCase() : "MONTHLY" : null;
  const days = parseInt(b.expires_days || "0", 10);
  if (!(days >= 0 && days <= 365)) throw bad("Invalid expiry");
  const expires_at = type === "lnk" && days ? new Date(Date.now() + days * 864e5).toISOString() : null;
  const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM items WHERE user_id = ? AND deleted_at IS NULL").bind(userId).first();
  if (count.n >= MAX_ITEMS_PER_USER) throw bad("You have reached the item limit. Delete some old items first.");
  const image_key = b.image_key ? await ownedKey(env, userId, b.image_key, "post") : null;
  const file_key = b.file_key && type !== "sub" ? await ownedFile(env, userId, b.file_key) : null;
  const ship_required = !!b.ship_required && type !== "sub";
  let ship_fee = 0;
  if (ship_required && b.ship_fee) {
    ship_fee = toMinor(b.ship_fee, currency);
    if (ship_fee < 0 || ship_fee > maxPaymentMinor(env, currency)) throw bad("Invalid shipping fee");
  }
  const stock = type === "sub" ? null : cleanStock(b.stock);
  const id = newId();
  await env.DB.prepare(
    `INSERT INTO items (id, user_id, type, name, description, note, amount_minor, currency, cycle, custom_amount, expires_at, source, image_key, ship_required, ship_fee_minor, file_key, is_private, profile_plan, stock)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
  ).bind(
    id,
    userId,
    type,
    name,
    str(b.description, { max: 500, field: "Description" }) || null,
    str(b.note, { max: 500, field: "Note" }) || null,
    amount,
    currency,
    cycle,
    custom ? 1 : 0,
    expires_at,
    source,
    image_key,
    ship_required ? 1 : 0,
    ship_fee,
    file_key,
    type === "sub" && b.private ? 1 : 0,
    type === "sub" && b.profile_plan ? 1 : 0,
    stock
  ).run();
  return env.DB.prepare("SELECT * FROM items WHERE id = ?").bind(id).first();
}
// Stock: empty = unlimited, otherwise a whole number 0..1,000,000
function cleanStock(v) {
  if (v === null || v === void 0 || v === "") return null;
  const n = Number(v);
  if (!Number.isInteger(n) || n < 0 || n > 1e6) throw bad("Stock must be a whole number (or leave it empty for unlimited)");
  return n;
}
async function setStock(env, request, id) {
  const u = await requireUser(env, request);
  const b = await readJson(request);
  if (await env.DB.prepare("SELECT 1 FROM items WHERE id = ? AND dropship_vid IS NOT NULL").bind(String(id).slice(0, 64)).first())
    throw bad("Stock for CJ products is updated automatically from CJ every day.", "ds_stock_auto");
  const stock = cleanStock(b.stock);
  const r = await env.DB.prepare("UPDATE items SET stock = ? WHERE id = ? AND user_id = ? AND type != 'sub' AND deleted_at IS NULL").bind(stock, String(id).slice(0, 64), u.id).run();
  if (!r.meta.changes) throw notFound("Item not found");
  return json({ ok: true, stock });
}
// ---------- Dropshipping through CJdropshipping ----------
// Every seller can connect their OWN CJ account (their API key is stored encrypted). GalaxyVy takes its normal fee on the sale;
// the seller's CJ wallet pays CJ. Flow: import a CJ product as a pay link -> buyer pays on GalaxyVy (money is held by GalaxyVy)
// -> order is created at CJ and paid from the seller's CJ wallet -> tracking from CJ marks it shipped, emails the buyer and
// starts the normal hold on the seller's money. Nothing shipped after DROPSHIP_REFUND_DAYS -> the buyer is refunded automatically.
var CJ_BASE = (env) => (env.CJ_API_BASE || "https://developers.cjdropshipping.com/api2.0/v1").replace(/\/$/, "");
var dropshipOn = (env) => env.DROPSHIP_ENABLED !== "0";
var DS_HELD_UNTIL = "9999-12-31T00:00:00.000Z";  // seller's money from a dropship sale stays held until CJ gives tracking
var DS_REFUND_DAYS = (env) => parseFloat(env.DROPSHIP_REFUND_DAYS || "10");
var DS_COUNTRIES = { US: "United States", GB: "United Kingdom", CA: "Canada", AU: "Australia", NZ: "New Zealand", IE: "Ireland", DE: "Germany", FR: "France", IT: "Italy", ES: "Spain", NL: "Netherlands", BE: "Belgium", SE: "Sweden", DK: "Denmark", NO: "Norway", CH: "Switzerland", AT: "Austria", PL: "Poland", AE: "United Arab Emirates", SA: "Saudi Arabia", SG: "Singapore", MY: "Malaysia", PH: "Philippines", TH: "Thailand", JP: "Japan", IN: "India", LK: "Sri Lanka", ZA: "South Africa", MX: "Mexico", BR: "Brazil" };
// share the seller keeps after GalaxyVy's fee (set by PLATFORM_FEE_BPS)
var dsKeep = (env) => 1 - feeBps(env) / 10000;
var DS_MAX_QTY = 5;
// The sizes/colours a dropship item offers: [{vid, name, cost, out}] (older items: just their one variant)
var dsVariants = (i) => { try { const v = JSON.parse(i.dropship_variants || "null"); if (Array.isArray(v) && v.length) return v; } catch {} return i.dropship_vid ? [{ vid: i.dropship_vid, name: "", cost: i.dropship_cost_usd || 0 }] : []; };
// Brands that are often copied: a dropship product may not use them (counterfeits break card-network and Stripe rules)
var DS_BLOCKED = /\b(nike|adidas|jordan|yeezy|gucci|louis\s*vuitton|chanel|rolex|cartier|prada|dior|herm[eè]s|balenciaga|versace|burberry|fendi|supreme|ray[\s-]?ban|oakley|disney|marvel|pok[eé]mon|hello\s*kitty|sanrio|labubu|lego|barbie|airpods?|beats\s+by|dyson|stanley\s+(cup|tumbler)|north\s*face|replicas?|counterfeit|1\s*:\s*1\s+(copy|quality)|aaa\s+quality|fake)\b/i;
// How many dropship sales a seller can take per day: 5 until 10 orders have shipped, then 50
async function dsDailyLimit(env, userId) {
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM dropship_orders WHERE owner_id = ? AND status = 'shipped'").bind(userId).first();
  return r.n >= 10 ? parseInt(env.DROPSHIP_DAILY_ORDERS || "50", 10) : parseInt(env.DROPSHIP_NEW_DAILY_ORDERS || "5", 10);
}
function dsBlockReason(env, u) {
  if (!dropshipOn(env)) return "Dropshipping is turned off right now.";
  if (u.dropship_paused) return "Dropshipping is paused on your account because of buyer disputes. Contact support.";
  if (u.kyc_status !== "verified") return "Verify your ID first (Account → Verify identity). It keeps buyers safe.";
  return null;
}
async function requireDropship(env, request, { needKey = true } = {}) {
  const u = await requireUser(env, request);
  const why = dsBlockReason(env, u);
  if (why) throw forbidden(why);
  if (needKey && !u.cj_key_enc) throw bad("Connect your CJdropshipping account first.", "cj_not_connected");
  return u;
}
// The seller's CJ key is encrypted with a key derived from a server secret, so the database alone can't reveal it
async function cjCryptoKey(env) {
  const secret = env.DATA_KEY || env.STRIPE_WEBHOOK_SECRET;
  if (!secret) throw new HttpError(503, "Server key not set", "no_data_key");
  const raw = await crypto.subtle.digest("SHA-256", enc.encode("galaxyvy-cj-key-v1|" + secret));
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}
async function cjSeal(env, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await cjCryptoKey(env), enc.encode(text)));
  return btoa(String.fromCharCode(...iv)) + "." + btoa(String.fromCharCode(...ct));
}
async function cjOpen(env, sealed) {
  try {
    const [a, b2] = String(sealed).split(".");
    const iv = Uint8Array.from(atob(a), (c) => c.charCodeAt(0)), ct = Uint8Array.from(atob(b2), (c) => c.charCodeAt(0));
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, await cjCryptoKey(env), ct));
  } catch { return null; }
}
async function cjSignIn(env, apiKey) {
  let res, j = {};
  try {
    res = await fetch(CJ_BASE(env) + "/authentication/getAccessToken", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ apiKey }) });
    j = await res.json().catch(() => ({}));
  } catch { return { ok: false, message: "CJ could not be reached. Try again in a minute." }; }
  const tok = j?.data?.accessToken;
  if (!res.ok || !tok) return { ok: false, message: String(j?.message || "CJ didn't accept that key").slice(0, 160) };
  const exp = Date.parse(j.data.accessTokenExpiryDate || "") || Date.now() + 10 * 864e5;
  return { ok: true, token: tok, exp: Math.min(exp - 864e5, Date.now() + 14 * 864e5) };
}
// owner: a users row (needs id, cj_key_enc, cj_token, cj_token_exp)
async function cjToken(env, owner, fresh = false) {
  if (!owner?.cj_key_enc) throw new HttpError(400, "CJdropshipping isn't connected.", "cj_not_connected");
  if (!fresh && owner.cj_token && +owner.cj_token_exp > Date.now()) return owner.cj_token;
  const key = await cjOpen(env, owner.cj_key_enc);
  if (!key) throw new HttpError(400, "Reconnect your CJdropshipping account.", "cj_reconnect");
  const r = await cjSignIn(env, key);
  if (!r.ok) throw new HttpError(502, "Couldn't sign in to CJdropshipping: " + r.message, "cj_auth");
  owner.cj_token = r.token; owner.cj_token_exp = r.exp;
  await env.DB.prepare("UPDATE users SET cj_token = ?, cj_token_exp = ? WHERE id = ?").bind(r.token, r.exp, owner.id).run();
  return r.token;
}
// CJ allows about 1 request per second per account: queue each seller's calls ~1.1s apart
// (time slots, not shared promises: a promise from one request can't be awaited by another)
var _cjNext = new Map();
function cjTurn(id) {
  const now = Date.now(), at = Math.max(now, _cjNext.get(id) || 0);
  _cjNext.set(id, at + 1100);
  if (_cjNext.size > 500) for (const [k, t] of _cjNext) if (t < now) _cjNext.delete(k);
  return at > now ? new Promise((r) => setTimeout(r, at - now)) : Promise.resolve();
}
var cjTooFast = (res, j) => res?.status === 429 || /QPS|too many requests/i.test(String(j?.message || ""));
async function cj(env, owner, path, { method = "GET", body, query } = {}, retry = true, busy = 0) {
  await cjTurn(owner?.id || "_");
  let tok;
  try { tok = await cjToken(env, owner); } catch (e) { return { ok: false, message: e.message, auth: true }; }
  const url = new URL(CJ_BASE(env) + path);
  if (query) for (const [k, v] of Object.entries(query)) if (v != null && v !== "") url.searchParams.set(k, String(v));
  let res, j = {};
  try {
    res = await fetch(url.toString(), { method, headers: { "CJ-Access-Token": tok, "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : void 0 });
    j = await res.json().catch(() => ({}));
  } catch (e) { return { ok: false, message: "CJ could not be reached: " + String(e?.message || e).slice(0, 100) }; }
  if (retry && (res.status === 401 || [1600001, 1600003].includes(j?.code))) { owner.cj_token = null; return cj(env, owner, path, { method, body, query }, false, busy); }
  if (cjTooFast(res, j) && busy < 3) { await new Promise((r) => setTimeout(r, 1300)); return cj(env, owner, path, { method, body, query }, retry, busy + 1); }
  return { ok: res.ok && (j.result === true || j.code === 200), code: j.code, message: j.message || `HTTP ${res.status}`, data: j.data };
}
function cjRef(raw) {
  const s = String(raw || "").trim();
  // Any CJ product link: desktop (…-p-<id>.html), phone (m.cjdropshipping.com/product/details/<id>), app share links, ?pid=
  const m = /-p-([0-9A-Za-z-]{8,64})\.html/i.exec(s);
  if (m) return { pid: m[1] };
  const q = /[?&#](?:pid|id|productId|product_id)=([0-9A-Za-z-]{8,64})/i.exec(s);
  if (q) return { pid: q[1] };
  if (/^https?:\/\//i.test(s)) {
    let u; try { u = new URL(s); } catch { u = null; }
    if (u && /(^|\.)cjdropshipping\.(com|cn)$/i.test(u.hostname)) {
      const d = /\/(?:product\/)?details?\/([0-9A-Za-z-]{8,64})/i.exec(u.pathname + u.hash);
      if (d) return { pid: d[1] };
      const segs = (u.pathname + "/" + u.hash.replace(/^#\/?/, "")).split(/[/?#]/).filter((x) => /^[0-9A-Za-z-]{8,64}$/.test(x) && /\d/.test(x));
      if (segs.length) return { pid: segs[segs.length - 1] };
    }
    throw bad("That doesn't look like a CJdropshipping product link. Open the product on CJ and copy its link.");
  }
  if (/^CJ[A-Z0-9]{4,30}$/i.test(s)) return { productSku: s.toUpperCase() };
  if (/^[0-9A-Za-z-]{8,64}$/.test(s)) return { pid: s };
  throw bad("Paste a CJdropshipping product link, product ID, or SKU (starts with CJ).");
}
var stripHtml = (h) => String(h || "").replace(/<(script|style)[\s\S]*?<\/\1>/gi, " ").replace(/<br\s*\/?>|<\/p>|<\/li>/gi, "\n").replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&#39;|&apos;/g, "'").replace(/&quot;/g, '"').replace(/[ \t]+/g, " ").replace(/\n\s*\n+/g, "\n").trim();
async function cjProduct(env, owner, ref) {
  const r = await cj(env, owner, "/product/query", { query: ref });
  if (r.auth) throw bad(r.message, "cj_auth");
  if (!r.ok || !r.data) throw bad("CJ couldn't find that product: " + String(r.message || "").slice(0, 120), "cj_not_found");
  return r.data;
}
function cjVariantStock(v) {
  const inv = v.inventories || v.variantInventory || [];
  let total = 0, known = false;
  for (const x of inv) for (const y of (x.inventory || [x])) if (y && y.totalInventory != null) { total += +y.totalInventory || 0; known = true; }
  return known ? total : null;
}
async function cjFreightRaw(env, owner, vid, from, country) {
  const r = await cj(env, owner, "/logistic/freightCalculate", { method: "POST", body: { startCountryCode: from, endCountryCode: country, products: [{ quantity: 1, vid }] } });
  if (!r.ok || !Array.isArray(r.data)) return { opts: [], msg: r.ok ? "" : String(r.message || "").slice(0, 160) };
  return { opts: r.data.map((o) => ({ name: o.logisticName, days: o.logisticAging, price: +(o.totalPostageFee ?? o.logisticPrice) || 0, from })).filter((o) => o.name), msg: "" };
}
async function cjFreight(env, owner, vid, from, country) {
  return (await cjFreightRaw(env, owner, vid, from, country)).opts;
}
// Which warehouses (countries) this variant can ship from: CJ's stock list first, China as the fallback
async function cjOrigins(env, owner, vid, variant) {
  const out = [];
  const add = (c, n) => { c = String(c || "").toUpperCase(); if (/^[A-Z]{2}$/.test(c) && (n == null || +n > 0) && !out.includes(c)) out.push(c); };
  for (const x of (variant?.inventories || [])) add(x.countryCode, x.totalInventory ?? x.totalInventoryNum);
  const r = await cj(env, owner, "/product/stock/queryByVid", { query: { vid } });
  if (r.ok && Array.isArray(r.data)) for (const x of r.data) add(x.countryCode || x.areaEn, x.totalInventoryNum ?? x.storageNum ?? x.totalInventory);
  if (!out.includes("CN")) out.push("CN");
  return out.slice(0, 3);
}
// All shipping options to one country, from every warehouse that has the variant
async function cjFreightAll(env, owner, vid, origins, country) {
  const res = await Promise.all(origins.map((o) => cjFreightRaw(env, owner, vid, o, country)));
  return { opts: res.flatMap((r) => r.opts), msg: res.map((r) => r.msg).find(Boolean) || "" };
}
// Connect / disconnect the seller's own CJ account
async function dropshipConnect(env, request) {
  const u = await requireDropship(env, request, { needKey: false });
  await rateLimit(env, `cjconnect:${u.id}`, 10, 36e5);
  const b = await readJson(request);
  const key = String(b.api_key || "").trim();
  if (key.length < 10 || key.length > 300 || /\s/.test(key)) throw bad("Paste the API key from CJ (Authorization → API).");
  const r = await cjSignIn(env, key);
  if (!r.ok) throw bad("CJ didn't accept that key: " + r.message, "cj_auth");
  await env.DB.prepare("UPDATE users SET cj_key_enc = ?, cj_token = ?, cj_token_exp = ? WHERE id = ?").bind(await cjSeal(env, key), r.token, r.exp, u.id).run();
  await audit(env, u.id, "cj_connected", u.id, {});
  return json({ ok: true });
}
async function dropshipDisconnect(env, request) {
  const u = await requireUser(env, request);
  await env.DB.prepare("UPDATE users SET cj_key_enc = NULL, cj_token = NULL, cj_token_exp = NULL WHERE id = ?").bind(u.id).run();
  await audit(env, u.id, "cj_disconnected", u.id, {});
  return json({ ok: true });
}
async function dropshipSettings(env, request) {
  const u = await requireUser(env, request);
  const b = await readJson(request);
  const cap = b.daily_cap === void 0 ? u.cj_daily_cap : Math.round(Number(b.daily_cap));
  if (!(cap >= 10 && cap <= 5000)) throw bad("Daily CJ spending limit must be between $10 and $5000.");
  const auto = b.auto_pay === void 0 ? u.cj_auto_pay : (b.auto_pay ? 1 : 0);
  await env.DB.prepare("UPDATE users SET cj_daily_cap = ?, cj_auto_pay = ? WHERE id = ?").bind(cap, auto, u.id).run();
  return json({ ok: true });
}
// Look up a CJ product: name, photos, variants with cost and stock
async function dropshipLookup(env, request) {
  const u = await requireDropship(env, request);
  await rateLimit(env, `cj:${u.id}`, 300, 36e5);
  const b = await readJson(request);
  const p = await cjProduct(env, u, cjRef(b.ref));
  return json({
    pid: p.pid, name: p.productNameEn, image: p.bigImage || (p.productImageSet || [])[0] || null, images: (p.productImageSet || []).slice(0, 6),
    description: stripHtml(p.description).slice(0, 500),
    variants: (p.variants || []).map((v) => ({ vid: v.vid, name: v.variantKey || v.variantNameEn || v.variantSku, key: v.variantKey, cost: +v.variantSellPrice || 0, image: v.variantImage || null, stock: cjVariantStock(v) })),
    countries: DS_COUNTRIES, blocked: DS_BLOCKED.test(p.productNameEn || "")
  });
}
function cleanDsCountries(list) {
  const out = [...new Set((Array.isArray(list) ? list : []).map((c) => String(c).toUpperCase()).filter((c) => DS_COUNTRIES[c]))];
  if (!out.length) throw bad("Choose at least one country to ship to.");
  if (out.length > 30) throw bad("Choose up to 30 countries.");
  return out;
}
// Shipping methods that work for every chosen country, with the highest price and the delivery time range
async function dropshipQuote(env, request) {
  const u = await requireDropship(env, request);
  await rateLimit(env, `cj:${u.id}`, 300, 36e5);
  const b = await readJson(request);
  const vid = String(b.vid || "").slice(0, 64);
  if (!vid) throw bad("Choose a variant first.");
  const countries = cleanDsCountries(b.countries);
  const given = Array.isArray(b.origins) ? b.origins.map((c) => String(c).toUpperCase()).filter((c) => /^[A-Z]{2}$/.test(c)).slice(0, 3) : [];
  const origins = given.length ? given : await cjOrigins(env, u, vid, null);
  const per = await Promise.all(countries.map((c) => cjFreightAll(env, u, vid, origins, c)));
  // A method can be offered only if the same carrier from the same warehouse reaches every chosen country
  const byKey = {};
  per.forEach((r, i) => r.opts.forEach((o) => { (byKey[o.from + "|" + o.name] ||= []).push({ ...o, country: countries[i] }); }));
  const methods = Object.entries(byKey).filter(([, v]) => v.length === countries.length).map(([key, v]) => {
    const nums = v.flatMap((x) => String(x.days || "").split(/[^0-9]+/).filter(Boolean).map(Number));
    return { name: v[0].name, from: v[0].from, price: Math.max(...v.map((x) => x.price)), days: nums.length ? `${Math.min(...nums)}–${Math.max(...nums)}` : "" };
  }).sort((a, b2) => a.price - b2.price);
  return json({
    methods, origins,
    missing: countries.filter((c, i) => !per[i].opts.length),
    // For each country on its own: does anything reach it, and if not, what CJ said
    per_country: countries.map((c, i) => ({ code: c, name: DS_COUNTRIES[c], ok: per[i].opts.length > 0, opts: per[i].opts, cheapest: per[i].opts.length ? Math.min(...per[i].opts.map((o) => o.price)) : null, reason: per[i].opts.length ? "" : (per[i].msg || "CJ has no shipping to this country for this product") }))
  });
}
// Copy the supplier's main photo into our storage so the pay link has its own picture
async function importImage(env, userId, src) {
  if (!src || !env.MEDIA) return null;
  let u; try { u = new URL(src); } catch { return null; }
  if (u.protocol !== "https:") return null;
  try {
    const res = await fetch(u.toString(), { redirect: "follow" });
    if (!res.ok) return null;
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.length < 100 || buf.length > 3 * 1024 * 1024) return null;
    const type = buf[0] === 255 && buf[1] === 216 ? "jpg" : buf[0] === 137 && buf[1] === 80 ? "png" : buf[8] === 87 && buf[9] === 69 ? "webp" : null;
    if (!type) return null;
    const key = `p/${newId()}.${type}`;
    await env.MEDIA.put(key, buf, { httpMetadata: { contentType: type === "jpg" ? "image/jpeg" : "image/" + type } });
    await env.DB.prepare("INSERT INTO media (key, user_id, kind, bytes) VALUES (?,?,?,?)").bind(key, userId, "post", buf.length).run();
    return key;
  } catch { return null; }
}
// Create the pay link. Costs are checked again on the server; the price must leave a profit after GalaxyVy's fee.
async function dropshipCreate(env, request) {
  const u = await requireDropship(env, request);
  const b = await readJson(request);
  const p = await cjProduct(env, u, cjRef(b.pid));
  const want = [...new Set((Array.isArray(b.vids) && b.vids.length ? b.vids : [b.vid]).map(String))].slice(0, 100);
  const chosen = want.map((id) => (p.variants || []).find((x) => x.vid === id)).filter(Boolean);
  if (!chosen.length || chosen.length !== want.length) throw bad("Some of those options are no longer available at CJ. Find the product again.");
  const name = String(b.name || p.productNameEn || "Product").replace(/\s+/g, " ").trim().slice(0, 100);
  const desc = String(b.description ?? stripHtml(p.description)).slice(0, 500);
  const optName = (v) => String(v.variantKey || v.variantNameEn || v.variantSku || "Option").slice(0, 60);
  for (const t of [name, desc, p.productNameEn || "", ...chosen.map(optName)]) {
    const m = DS_BLOCKED.exec(t);
    if (m) throw bad(`Brand-name or copy products can't be dropshipped ("${m[0]}"). Choose an unbranded product.`, "ds_blocked_brand");
  }
  const from = /^[A-Z]{2}$/.test(String(b.from || "")) ? b.from : "CN";
  const countries = cleanDsCountries(b.countries);
  const logistic = String(b.logistic || "").slice(0, 50);
  // Shipping is checked with the first option (sizes/colours of one product ship the same way)
  const picks = [];
  for (const c of countries) picks.push((await cjFreight(env, u, chosen[0].vid, from, c)).find((o) => o.name === logistic));
  if (!logistic || picks.some((x) => !x)) throw bad("That shipping method doesn't reach every chosen country. Check the countries again.");
  const ship = Math.max(...picks.map((x) => x.price));
  const variants = chosen.map((v) => ({ vid: v.vid, name: chosen.length > 1 ? optName(v) : "", cost: Math.round(((+v.variantSellPrice || 0) + ship) * 100) / 100, out: cjVariantStock(v) === 0 }));
  if (variants.every((v) => v.out)) throw bad("All the chosen options are out of stock at CJ.");
  const cost = Math.max(...variants.map((v) => v.cost));
  const price = Math.round(Number(b.price) * 100) / 100;
  if (!(price > 0)) throw bad("Enter your selling price.");
  if (price * dsKeep(env) - cost < 0.5) throw bad(`At $${price.toFixed(2)} you'd keep $${(price * dsKeep(env)).toFixed(2)} after GalaxyVy's fee, but CJ costs up to $${cost.toFixed(2)}. Raise the price.`, "no_profit");
  const nums = picks.flatMap((x) => String(x.days || "").split(/[^0-9]+/).filter(Boolean).map(Number));
  const days = nums.length ? `${Math.min(...nums)}–${Math.max(...nums)}` : "";
  const image_key = await importImage(env, u.id, (chosen.length === 1 && chosen[0].variantImage) || p.bigImage || (p.productImageSet || [])[0]);
  const item = await createItemFor(env, u.id, {
    type: "col", name, description: desc, amount: price, currency: "USD", ship_required: true, image_key,
    note: `Ships from overseas: about ${days ? days + " days" : "1–3 weeks"} after dispatch, with tracking. Ships to: ${countries.map((c) => DS_COUNTRIES[c]).join(", ")}.`
  }, "web");
  await env.DB.prepare(
    `UPDATE items SET dropship_vid = ?, dropship_pid = ?, dropship_logistic = ?, dropship_from = ?, dropship_countries = ?, dropship_days = ?, dropship_cost_usd = ?, dropship_checked_at = ?, dropship_variants = ?, stock = NULL WHERE id = ?`
  ).bind(variants[0].vid, p.pid, logistic, from, JSON.stringify(countries), days, cost, nowIso(), JSON.stringify(variants), item.id).run();
  await audit(env, u.id, "dropship_item_created", item.id, { pid: p.pid, options: variants.length, cost, price });
  return json({ ok: true, item: itemView(await env.DB.prepare("SELECT * FROM items WHERE id = ?").bind(item.id).first()) }, 201);
}
async function dropshipOrders(env, request) {
  const u = await requireUser(env, request);
  const { results } = await env.DB.prepare(
    `SELECT d.*, t.description, t.payer_name, t.gross_minor, t.currency, t.created_at AS paid_at, t.status AS txn_status FROM dropship_orders d
     JOIN transactions t ON t.id = d.txn_id WHERE d.owner_id = ? ORDER BY d.created_at DESC LIMIT 100`
  ).bind(u.id).all();
  const items = (await env.DB.prepare("SELECT id, name, amount_minor, currency, dropship_cost_usd, dropship_days, dropship_countries, stock, dropship_checked_at FROM items WHERE user_id = ? AND dropship_vid IS NOT NULL AND deleted_at IS NULL ORDER BY created_at DESC").bind(u.id).all()).results;
  return json({
    blocked: dsBlockReason(env, u), kyc_status: u.kyc_status || "none",
    connected: !!u.cj_key_enc, auto_pay: !!u.cj_auto_pay, daily_cap: u.cj_daily_cap, daily_orders: await dsDailyLimit(env, u.id), refund_days: DS_REFUND_DAYS(env),
    orders: results.map((d) => ({ id: d.id, status: d.status, cj_order_id: d.cj_order_id, cj_status: d.cj_status, cost: d.cost_usd, tracking: d.tracking, carrier: d.carrier, error: d.error, attempts: d.attempts, description: d.description, buyer: d.payer_name, amount: toMajor(d.gross_minor, d.currency), currency: d.currency, created_at: d.created_at, txn_status: d.txn_status })),
    items: items.map((i) => ({ id: i.id, name: i.name, price: toMajor(i.amount_minor, i.currency), cost: i.dropship_cost_usd, days: i.dropship_days, countries: JSON.parse(i.dropship_countries || "[]"), sold_out: i.stock != null && i.stock <= 0, checked_at: i.dropship_checked_at }))
  });
}
async function dropshipRetry(env, request, id, ctx) {
  const u = await requireDropship(env, request);
  const r = await env.DB.prepare("UPDATE dropship_orders SET status = 'pending', attempts = 0, error = NULL, next_try_at = NULL, updated_at = ? WHERE id = ? AND owner_id = ? AND status IN ('failed','held') AND cj_order_id IS NULL")
    .bind(nowIso(), String(id).slice(0, 64), u.id).run();
  if (!r.meta.changes) throw bad("This order can't be retried.");
  ctx.waitUntil(dropshipRun(env));
  return json({ ok: true });
}
// Called at checkout for a dropship item
async function dropshipCheckoutGuard(env, item) {
  const owner = await env.DB.prepare("SELECT id, cj_key_enc, kyc_status, dropship_paused FROM users WHERE id = ?").bind(item.user_id).first();
  if (!dropshipOn(env) || !owner?.cj_key_enc || owner.dropship_paused || owner.kyc_status !== "verified") throw bad("Sorry, this item isn't available right now.", "ds_unavailable");
  const today = await env.DB.prepare("SELECT COUNT(*) AS n FROM dropship_orders WHERE owner_id = ? AND created_at >= ?").bind(owner.id, new Date(Date.now() - 864e5).toISOString()).first();
  if (today.n >= await dsDailyLimit(env, owner.id)) throw bad("Sorry, this item is sold out for today. Please try again tomorrow.", "ds_daily_limit");
}
// Email the seller about their dropship orders
function dsNotify(env, owner, subject, lines) {
  if (!owner?.email) return Promise.resolve(false);
  const text = [...lines, "", "Open Dashboard → Dropship to see your orders."].join("\n");
  return sendEmail(env, { to: owner.email, subject: `\u{1F69A} ${subject}`, text, html: `<div style="font-family:system-ui,sans-serif;font-size:15px;line-height:1.5">${text.split("\n").map((l) => escHtml(l) || "&nbsp;").join("<br>")}</div>` });
}
// Refund the buyer in full (Stripe); the charge.refunded webhook then records it everywhere
async function dsRefundBuyer(env, d) {
  if (d.provider !== "stripe" || !d.provider_ref) return { ok: false };
  return stripe(env, "/v1/refunds", { method: "POST", idempotencyKey: `ds-refund-${d.txn_id}`, form: { payment_intent: d.provider_ref, reason: "requested_by_customer", "metadata[txn_id]": d.txn_id, "metadata[why]": "dropship_not_shipped" } });
}
// A refunded/disputed dropship sale: release the held sale money so it nets off against the refund
var dsReleaseHold = (env, txnId) => env.DB.prepare("UPDATE ledger SET available_at = ? WHERE txn_id = ? AND kind = 'sale' AND available_at = ?").bind(nowIso(), txnId, DS_HELD_UNTIL).run();
// Every few minutes (and right after a sale): send new orders to CJ, pick up tracking numbers, refund what never shipped
async function dropshipRun(env) {
  const now = nowIso();
  const owners = {};
  const ownerOf = async (id) => owners[id] ||= await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
  // A run that stopped half-way leaves 'sending' behind: try those again after 15 minutes
  await env.DB.prepare("UPDATE dropship_orders SET status = 'pending' WHERE status = 'sending' AND updated_at <= ? AND cj_order_id IS NULL").bind(new Date(Date.now() - 15 * 6e4).toISOString()).run();
  // First (no CJ calls needed): nothing shipped after N days -> refund the buyer before they dispute with their bank: refund the buyer before they dispute with their bank
  const late = (await env.DB.prepare(
    `SELECT d.*, t.provider, t.provider_ref, t.status AS txn_status, t.description AS txn_desc FROM dropship_orders d JOIN transactions t ON t.id = d.txn_id
     WHERE d.status IN ('pending','sending','placed','unpaid','held','failed') AND d.created_at <= ? LIMIT 10`
  ).bind(new Date(Date.now() - DS_REFUND_DAYS(env) * 864e5).toISOString()).all()).results;
  for (const d of late) {
    const owner = await ownerOf(d.owner_id);
    if (d.txn_status === "succeeded") {
      const r = await dsRefundBuyer(env, d);
      if (!r.ok) { await env.DB.prepare("UPDATE dropship_orders SET error = ?, updated_at = ? WHERE id = ?").bind("Automatic refund failed — refund it from Stripe", now, d.id).run(); await alert(env, "Dropship auto-refund failed", [`Transaction: ${d.txn_id}`, `Status: ${r.status}`]); continue; }
    }
    await env.DB.prepare("UPDATE dropship_orders SET status = 'refunded', error = ?, updated_at = ? WHERE id = ?").bind(`Not shipped within ${DS_REFUND_DAYS(env)} days — buyer refunded`, now, d.id).run();
    await dsReleaseHold(env, d.txn_id);
    await dsNotify(env, owner, "Buyer refunded: order didn't ship", [`Order for: ${d.txn_desc}`, `It didn't ship within ${DS_REFUND_DAYS(env)} days, so the buyer was refunded in full.`, d.cj_order_id ? `Cancel CJ order ${d.cj_order_id} in your CJ account to get your CJ money back.` : "Nothing was paid at CJ."]);
  }
  const pending = (await env.DB.prepare(
    `SELECT d.*, t.ship_json, t.status AS txn_status, t.payer_email, t.description AS txn_desc, i.dropship_vid, i.dropship_logistic, i.dropship_from, i.dropship_cost_usd
     FROM dropship_orders d JOIN transactions t ON t.id = d.txn_id JOIN items i ON i.id = d.item_id
     WHERE d.status = 'pending' AND (d.next_try_at IS NULL OR d.next_try_at <= ?) ORDER BY d.created_at LIMIT 10`
  ).bind(now).all()).results;
  for (const d of pending) {
    const owner = await ownerOf(d.owner_id);
    if (d.txn_status !== "succeeded") { await env.DB.prepare("UPDATE dropship_orders SET status = 'skipped', error = 'Payment was refunded or disputed', updated_at = ? WHERE id = ?").bind(now, d.id).run(); await dsReleaseHold(env, d.txn_id); continue; }
    if (!owner?.cj_key_enc) {
      await env.DB.prepare("UPDATE dropship_orders SET status = 'held', error = 'CJ account not connected', updated_at = ? WHERE id = ?").bind(now, d.id).run();
      await dsNotify(env, owner, "Order waiting: connect CJ", [`A buyer paid for: ${d.txn_desc}`, "Your CJdropshipping account isn't connected, so the order couldn't be sent.", "Connect CJ in Dropship, then press Retry on the order."]);
      continue;
    }
    const cap = +owner.cj_daily_cap || 200;
    const spent = await env.DB.prepare("SELECT COALESCE(SUM(cost_usd),0) AS s FROM dropship_orders WHERE owner_id = ? AND cost_usd IS NOT NULL AND status IN ('placed','shipped','unpaid') AND created_at >= ?").bind(d.owner_id, now.slice(0, 10)).first();
    if (spent.s + (d.dropship_cost_usd || 0) * (d.quantity || 1) > cap) {
      await env.DB.prepare("UPDATE dropship_orders SET status = 'held', error = ?, updated_at = ? WHERE id = ?").bind(`Your daily CJ spending limit of $${cap} was reached`, now, d.id).run();
      await dsNotify(env, owner, "Order on hold: daily limit reached", [`Order for: ${d.txn_desc}`, `Today's CJ spending would pass your $${cap} limit.`, "Press Retry on the order to send it anyway, or raise the limit."]);
      continue;
    }
    // Claim it first so two overlapping runs can never send the same order to CJ twice
    const claim = await env.DB.prepare("UPDATE dropship_orders SET status = 'sending', updated_at = ? WHERE id = ? AND status = 'pending'").bind(now, d.id).run();
    if (!claim.meta.changes) continue;
    const s = d.ship_json ? JSON.parse(d.ship_json) : {};
    const autoPay = !!owner.cj_auto_pay;
    const r = await cj(env, owner, "/shopping/order/createOrderV2", { method: "POST", body: {
      orderNumber: (`GV-${d.txn_id}` + (d.cj_status === "CANCELLED" ? "-" + Date.now().toString(36) : "")).slice(0, 50), shippingCountryCode: s.country_code, shippingCountry: s.country, shippingProvince: s.region || s.city, shippingCity: s.city,
      shippingAddress: s.line1, shippingAddress2: s.line2 || void 0, shippingZip: s.postal || void 0, shippingPhone: s.phone, shippingCustomerName: s.name,
      logisticName: d.dropship_logistic, fromCountryCode: d.dropship_from || "CN", payType: autoPay ? 2 : 3, platform: "Api",
      remark: "GalaxyVy order", products: [{ vid: d.vid || d.dropship_vid, quantity: d.quantity || 1 }]
    } });
    if (r.ok && r.data && (r.data.orderId || r.data.orderNumber)) {
      const st = String(r.data.orderStatus || "");
      const unpaid = autoPay ? ["UNPAID", "CREATED", "IN_CART"].includes(st) : true;
      const cost = +(r.data.actualPayment ?? r.data.orderAmount) || (d.dropship_cost_usd ? d.dropship_cost_usd * (d.quantity || 1) : null);
      await env.DB.prepare("UPDATE dropship_orders SET status = ?, cj_order_id = ?, cj_status = ?, cost_usd = ?, error = NULL, attempts = attempts + 1, updated_at = ? WHERE id = ? AND status = 'sending'")
        .bind(unpaid ? "unpaid" : "placed", String(r.data.orderId || r.data.orderNumber), st || null, cost, now, d.id).run();
      if (unpaid) await dsNotify(env, owner, "Pay this order at CJ", [`Order for: ${d.txn_desc}`, `CJ order: ${r.data.orderId || r.data.orderNumber}`, autoPay ? "Your CJ wallet was too low to pay it. Top up your CJ wallet and pay this order in your CJ account (My Orders). GalaxyVy checks every hour and sends tracking to the buyer once it ships." : "Auto-pay is off: pay this order in your CJ account.", `If it doesn't ship within ${DS_REFUND_DAYS(env)} days of the sale, the buyer is refunded automatically.`]);
    } else {
      const attempts = (d.attempts || 0) + 1, failed = attempts >= 3;
      await env.DB.prepare("UPDATE dropship_orders SET status = ?, error = ?, attempts = ?, next_try_at = ?, updated_at = ? WHERE id = ? AND status = 'sending'")
        .bind(failed ? "failed" : "pending", String(r.message || "CJ refused the order").slice(0, 300), attempts, new Date(Date.now() + 15 * 6e4).toISOString(), now, d.id).run();
      if (failed) await dsNotify(env, owner, "Order FAILED at CJ", [`Order for: ${d.txn_desc}`, `Reason: ${r.message || "unknown"}`, "Fix it in CJ and press Retry on the order.", `If it doesn't ship within ${DS_REFUND_DAYS(env)} days of the sale, the buyer is refunded automatically.`]);
    }
  }
  // Tracking: check each open order at most once an hour
  const open = (await env.DB.prepare(
    `SELECT d.*, t.payer_email, t.description AS txn_desc, t.ship_json FROM dropship_orders d JOIN transactions t ON t.id = d.txn_id
     WHERE d.status IN ('placed','unpaid') AND d.cj_order_id IS NOT NULL AND (d.checked_at IS NULL OR d.checked_at <= ?) LIMIT 30`
  ).bind(new Date(Date.now() - 36e5).toISOString()).all()).results;
  for (const d of open) {
    const owner = await ownerOf(d.owner_id);
    const r = await cj(env, owner, "/shopping/order/getOrderDetail", { query: { orderId: d.cj_order_id } });
    if (!r.ok || !r.data) { await env.DB.prepare("UPDATE dropship_orders SET checked_at = ? WHERE id = ?").bind(now, d.id).run(); continue; }
    const st = String(r.data.orderStatus || ""), track = r.data.trackNumber ? String(r.data.trackNumber).slice(0, 100) : null, carrier = r.data.logisticName ? String(r.data.logisticName).slice(0, 60) : null;
    if (track) {
      const avail = await availableAtFor(env, d.owner_id) || now;
      await env.DB.batch([
        env.DB.prepare("UPDATE dropship_orders SET status = 'shipped', cj_status = ?, tracking = ?, carrier = ?, checked_at = ?, updated_at = ? WHERE id = ? AND status IN ('placed','unpaid')").bind(st, track, carrier, now, now, d.id),
        env.DB.prepare("UPDATE transactions SET ship_status = 'shipped', ship_carrier = ?, ship_tracking = ?, shipped_at = COALESCE(shipped_at, ?) WHERE id = ? AND ship_status IS NOT NULL").bind(carrier, track, now, d.txn_id),
        // Now it has shipped, the seller's money starts the normal hold
        env.DB.prepare("UPDATE ledger SET available_at = ? WHERE txn_id = ? AND kind = 'sale' AND available_at = ?").bind(avail, d.txn_id, DS_HELD_UNTIL)
      ]);
      if (d.payer_email) await shippedEmail(env, { to: d.payer_email, business: owner?.business_name || owner?.full_name || "The seller", description: d.txn_desc, carrier, tracking: track, trackingLink: null, shipping: d.ship_json ? JSON.parse(d.ship_json) : null });
    } else if (st === "CANCELLED") {
      await env.DB.prepare("UPDATE dropship_orders SET status = 'failed', cj_status = ?, error = 'Cancelled at CJ', cj_order_id = NULL, checked_at = ?, updated_at = ? WHERE id = ? AND status IN ('placed','unpaid')").bind(st, now, now, d.id).run();
      await dsNotify(env, owner, "Order cancelled at CJ", [`Order for: ${d.txn_desc}`, `CJ order: ${d.cj_order_id}`, "Press Retry on the order to place it again.", `If it doesn't ship within ${DS_REFUND_DAYS(env)} days of the sale, the buyer is refunded automatically.`]);
    } else {
      const paid = ["PENDING", "PROCESSING", "UNSHIPPED", "SHIPPED", "DELIVERED"].includes(st);
      await env.DB.prepare("UPDATE dropship_orders SET status = ?, cj_status = ?, checked_at = ?, updated_at = ? WHERE id = ? AND status IN ('placed','unpaid')").bind(paid ? "placed" : d.status, st || d.cj_status, now, now, d.id).run();
    }
  }
}
// A card dispute on a dropship sale: 2 or more in 60 days pauses dropshipping for that seller
async function dropshipDispute(env, txn) {
  if (!txn?.item_id) return;
  const ds = await env.DB.prepare("SELECT id FROM dropship_orders WHERE txn_id = ?").bind(txn.id).first();
  if (!ds) return;
  await env.DB.prepare("UPDATE dropship_orders SET error = 'Buyer opened a card dispute', updated_at = ? WHERE id = ?").bind(nowIso(), ds.id).run();
  await audit(env, null, "dropship_dispute", txn.id, { owner: txn.owner_id });
  const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'dropship_dispute' AND json_extract(details, '$.owner') = ? AND created_at >= ?").bind(txn.owner_id, new Date(Date.now() - 60 * 864e5).toISOString()).first().catch(() => ({ n: 0 }));
  if (n.n >= 2) {
    await env.DB.prepare("UPDATE users SET dropship_paused = 1 WHERE id = ?").bind(txn.owner_id).run();
    const owner = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(txn.owner_id).first();
    await dsNotify(env, owner, "Dropshipping paused", ["Buyers opened card disputes on your dropship orders, so dropshipping is paused on your account.", "Contact support to talk about it."]);
    await alert(env, "Dropshipping paused for a seller (disputes)", [`Seller: ${owner?.email || txn.owner_id}`, `Disputes in 60 days: ${n.n}`, "Unpause: UPDATE users SET dropship_paused = 0 WHERE id = '" + txn.owner_id + "'"]);
  }
}
// Once a day: is each product still in stock, and does the price still leave a profit?
async function dropshipDaily(env) {
  const today = new Date().toISOString().slice(0, 10);
  const last = await env.DB.prepare("SELECT value FROM settings WHERE key = 'dropship_check_day'").first();
  if (last?.value === today) return;
  await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('dropship_check_day', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(today).run();
  const items = (await env.DB.prepare("SELECT i.* FROM items i JOIN users u ON u.id = i.user_id WHERE i.dropship_vid IS NOT NULL AND i.deleted_at IS NULL AND u.cj_key_enc IS NOT NULL ORDER BY i.user_id LIMIT 500").all()).results;
  const notes = {}, owners = {};
  for (const i of items) {
    const owner = owners[i.user_id] ||= await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(i.user_id).first();
    const say = (t) => (notes[i.user_id] ||= []).push(t);
    let p; try { p = await cjProduct(env, owner, { pid: i.dropship_pid }); } catch (e) { if (e.code === "cj_auth") continue; say(`${i.name}: not found at CJ any more — marked sold out`); await env.DB.prepare("UPDATE items SET stock = 0 WHERE id = ?").bind(i.id).run(); continue; }
    const countries = JSON.parse(i.dropship_countries || "[]");
    const quotes = await Promise.all(countries.map((c) => cjFreight(env, owner, i.dropship_vid, i.dropship_from || "CN", c)));
    const ship = quotes.map((q) => q.find((o) => o.name === i.dropship_logistic));
    const shipPrice = ship.some((x) => !x) ? null : Math.max(...ship.map((x) => x.price));
    const priceUsd = i.amount_minor / 100;
    // Each size/colour: still at CJ, in stock, and still profitable?
    const before = dsVariants(i);
    const after = before.map((ov) => {
      const v = (p.variants || []).find((x) => x.vid === ov.vid);
      const cost = v && shipPrice != null ? Math.round(((+v.variantSellPrice || 0) + shipPrice) * 100) / 100 : ov.cost;
      const out = !v || cjVariantStock(v) === 0 || shipPrice == null || priceUsd * dsKeep(env) - cost < 0.5;
      return { ...ov, cost, out };
    });
    const live = after.filter((v) => !v.out);
    const cost = live.length ? Math.max(...live.map((v) => v.cost)) : null;
    const stmts = [env.DB.prepare("UPDATE items SET dropship_checked_at = ?, dropship_cost_usd = COALESCE(?, dropship_cost_usd), dropship_variants = ? WHERE id = ?").bind(nowIso(), cost, JSON.stringify(after), i.id)];
    after.forEach((v, k) => { if (v.out !== !!before[k].out && after.length > 1) say(`${i.name} (${v.name}): ${v.out ? "unavailable at CJ or no longer profitable — hidden from buyers" : "available again"}`); });
    let why = null;
    if (shipPrice == null) why = "the shipping method no longer reaches every country";
    else if (!live.length) why = "out of stock at CJ, or CJ's cost is now too high for your price";
    if (why && i.stock !== 0) { stmts.push(env.DB.prepare("UPDATE items SET stock = 0 WHERE id = ?").bind(i.id)); say(`${i.name}: ${why} — marked sold out`); }
    else if (!why && i.stock === 0) { stmts.push(env.DB.prepare("UPDATE items SET stock = NULL WHERE id = ?").bind(i.id)); say(`${i.name}: available again at CJ — back on sale`); }
    await env.DB.batch(stmts);
  }
  for (const [uid, lines] of Object.entries(notes)) await dsNotify(env, owners[uid], "Daily product check", lines);
}
// Links in posts and comments: only YouTube and Google Drive. WhatsApp and every other link are refused,
// so posts can't be used to move buyers off GalaxyVy or to spread spam.
var LINK_ALLOWED_HOSTS = /^(?:(?:www\.|m\.)?youtube\.com|youtu\.be|drive\.google\.com)$/i;
var LINK_TLDS = "com|net|org|lk|me|io|co|ly|gl|link|app|site|info|xyz|gg|tv|uk|biz|online|store|shop|cc|ws|tk|ml|ga|cf|gq|ai|de|ru|cn";
var URL_IN_TEXT = new RegExp(`(?:https?:\\/\\/[^\\s<>"']+|\\b(?:www\\.)?(?:[a-z0-9-]+\\.)+(?:${LINK_TLDS})\\b(?:\\/[^\\s<>"']*)?)`, "gi");
function checkLinks(text, field) {
  if (!text) return;
  if (/wa\s*\.\s*me|whats\s*app\s*\.\s*com|chat\s*\.\s*whatsapp|api\s*\.\s*whatsapp/i.test(text)) throw bad(`WhatsApp links aren't allowed in ${field}s. Buyers can message you on GalaxyVy instead.`, "link_not_allowed");
  for (const m of text.match(URL_IN_TEXT) || []) {
    let host = "";
    try { host = new URL(/^https?:/i.test(m) ? m : "https://" + m).hostname; } catch { host = m; }
    if (!LINK_ALLOWED_HOSTS.test(host)) throw bad(`Only YouTube and Google Drive links can go in ${field}s. Please remove: ${m.slice(0, 60)}`, "link_not_allowed");
  }
}
// A post with no price (photo, short video and/or caption): public, or for subscribers only
async function createPost(env, userId, b) {
  const caption = str(b.description, { max: 1000, field: "Caption" }) || null;
  checkLinks(caption, "caption");
  const image_key = b.image_key ? await ownedKey(env, userId, b.image_key, "post", POST_KEY_RE) : null;
  const video = b.video_key ? await ownedKey(env, userId, b.video_key, "post", VIDEO_KEY_RE) : null;
  if (!image_key && !caption && !video) throw bad("Add a photo, a video or a caption");
  if (video && await env.DB.prepare("SELECT 1 FROM items WHERE video = ?").bind(video).first()) throw bad("That video is already used in another post. Please upload it again.");
  const fans_only = !!b.fans_only;
  const [count, plans, posts] = await env.DB.batch([
    env.DB.prepare("SELECT COUNT(*) AS n FROM items WHERE user_id = ? AND deleted_at IS NULL").bind(userId),
    env.DB.prepare("SELECT COUNT(*) AS n FROM items WHERE user_id = ? AND type = 'sub' AND profile_plan = 1 AND deleted_at IS NULL AND hidden = 0").bind(userId),
    env.DB.prepare("SELECT COUNT(*) AS n FROM items WHERE user_id = ? AND is_post = 1 AND deleted_at IS NULL").bind(userId)
  ]);
  if (count.results[0].n >= MAX_ITEMS_PER_USER) throw bad("You have reached the item limit. Delete some old items first.");
  if (posts.results[0].n >= MAX_POSTS_PER_USER) throw bad(`You can have up to ${MAX_POSTS_PER_USER} posts. Delete an old post to add a new one.`, "post_limit");
  if (fans_only && !plans.results[0].n) throw bad("Set your subscription price first (Edit Profile → Subscription), so fans have a way to subscribe.", "no_plan");
  const used = await env.DB.prepare("SELECT 1 FROM items WHERE image_key = ?").bind(image_key || "").first();
  if (used) throw bad("That photo is already used in another post. Please upload it again.");
  const id = newId();
  await env.DB.prepare(
    `INSERT INTO items (id, user_id, type, name, description, amount_minor, currency, source, image_key, is_post, fans_only, video)
     VALUES (?,?,'col',?,?,0,'USD','web',?,1,?,?)`
  ).bind(id, userId, caption ? caption.replace(/\s+/g, " ").slice(0, 100) : video ? "Video" : "Photo", caption, image_key, fans_only ? 1 : 0, video).run();
  return env.DB.prepare("SELECT * FROM items WHERE id = ?").bind(id).first();
}
async function createItem(env, request) {
  const u = await requireUser(env, request);
  const item = await createItemFor(env, u.id, await readJson(request), "web");
  return json({ item: itemView(item) });
}
async function deleteItem(env, request, id) {
  const u = await requireUser(env, request);
  const r = await env.DB.prepare("UPDATE items SET deleted_at = ? WHERE id = ? AND user_id = ? AND deleted_at IS NULL").bind(nowIso(), id, u.id).run();
  if (!r.meta.changes) throw notFound("Item not found");
  const { results: subs } = await env.DB.prepare("SELECT * FROM subscriptions WHERE item_id = ? AND status IN ('active','past_due')").bind(id).all();
  let failed = 0;
  for (const s of subs) await cancelAtProvider(env, s, "Plan deleted by the merchant").catch(() => {
    failed++;
  });
  return json({ ok: true, cancelled: subs.length - failed, cancel_failed: failed });
}
async function markShipped(env, request, txnId, ctx) {
  const u = await requireUser(env, request);
  const b = await readJson(request);
  const carrier = str(b.carrier, { max: 60, field: "Courier" }) || null;
  const tracking = str(b.tracking, { max: 100, field: "Tracking number" }) || null;
  let trackingLink = str(b.tracking_url, { max: 500, field: "Tracking link" }) || null;
  if (await env.DB.prepare("SELECT 1 FROM dropship_orders WHERE txn_id = ? AND owner_id = ?").bind(String(txnId).slice(0, 64), u.id).first())
    throw bad("Dropship orders are marked shipped automatically when CJ sends the tracking number.", "ds_auto_ship");
  if (trackingLink) {
    let ok = false;
    try { const lu = new URL(trackingLink); ok = lu.protocol === "https:" && !!lu.hostname && !lu.username && !lu.password; } catch {}
    if (!ok) throw bad("The tracking link must be a full web address starting with https://");
  }
  const r = await env.DB.prepare(
    `UPDATE transactions SET ship_status = 'shipped', ship_carrier = ?, ship_tracking = ?, shipped_at = COALESCE(shipped_at, ?)
     WHERE id = ? AND owner_id = ? AND ship_status IS NOT NULL`
  ).bind(carrier, tracking, nowIso(), String(txnId).slice(0, 64), u.id).run();
  if (!r.meta.changes) throw notFound("Order not found");
  const t = await env.DB.prepare("SELECT * FROM transactions WHERE id = ?").bind(txnId).first();
  if (t.payer_email) ctx.waitUntil(shippedEmail(env, {
    to: t.payer_email,
    business: u.business_name || u.full_name || "The seller",
    description: t.description,
    carrier,
    tracking,
    trackingLink,
    shipping: t.ship_json ? JSON.parse(t.ship_json) : null
  }));
  return json({ ok: true, transaction: txnView(t), emailed: !!t.payer_email });
}
var BANK_FIELDS = ["holder", "routing", "account", "type", "sort", "iban", "bic", "ifsc", "bank", "swift", "address"];
async function requestWithdrawal(env, request, ctx) {
  const u = await requireUser(env, request);
  if (!u.email_verified) throw forbidden("Confirm your email address before withdrawing. Check your inbox for the link.");
  if (kycRequired(env) && u.kyc_status !== "verified" && !u.stripe_payouts_ready) throw new HttpError(403, "Verify your identity. Tap “Verify identity” on the Withdraw page.", "kyc_required");
  await rateLimit(env, `wd:${u.id}`, 5, 36e5);
  const b = await readJson(request);
  const currency = cleanCurrency(b.currency);
  // Bank transfer (and automatic Stripe payouts) only
  const method = b.method === "bank" ? "bank" : null;
  if (!method) throw bad("Choose bank transfer");
  const amount = toMinor(b.amount, currency);
  const min = minWithdraw(env, method, currency);
  if (amount < toMinor(min, currency)) throw bad(`Minimum withdrawal is ${min} ${currency}`);
  let destination, country, bankDetails = null;
  {
    country = str(b.country, { max: 60, required: true, field: "Country" });
    const d = {};
    for (const k of BANK_FIELDS) {
      const v = str(b.bank_details?.[k], { max: 120, field: "Bank details" });
      if (v) d[k] = v;
    }
    if (!d.holder || !(d.account || d.iban)) throw bad("Please complete your bank details");
    bankDetails = JSON.stringify(d);
    const acct = String(d.account || d.iban);
    destination = `${d.holder} ****${acct.slice(-4)}`;
  }
  const notes = str(b.notes, { max: 500, field: "Notes" }) || null;
  const fp = await bankPrints(env, JSON.parse(bankDetails));
  const flag = await checkSelfReferral(env, u, fp);
  const id = newId();
  const r = await env.DB.prepare(
    `INSERT INTO withdrawals (id, user_id, currency, amount_minor, method, destination, country, bank_details, notes, bank_fp, holder_fp, flag)
     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?11, ?12, ?13
     WHERE (SELECT COALESCE(SUM(amount_minor), 0) FROM ledger WHERE user_id = ?2 AND currency = ?3 AND (available_at IS NULL OR available_at <= ?10))
         - (SELECT COALESCE(SUM(amount_minor), 0) FROM withdrawals WHERE user_id = ?2 AND currency = ?3 AND status != 'rejected')
         >= ?4`
  ).bind(id, u.id, currency, amount, "Bank Transfer", destination, country, bankDetails, notes, nowIso(), fp.bank_fp, fp.holder_fp, flag).run();
  if (!r.meta.changes) throw bad(`Insufficient available ${currency} balance. New payments are on hold for ${holdDaysFor(env, u)} days before you can withdraw them.`, "insufficient_funds");
  ctx.waitUntil(notifyAdmin(env, "New withdrawal request", [
    `User: ${u.full_name} <${u.email}>`,
    `Amount: ${toMajor(amount, currency)} ${currency}`,
    `Method: ${method}`,
    `To: ${destination}`,
    ...(flag ? [`⚠ ${flag}`] : [])
  ]));
  return json({ ok: true, id });
}
async function createApiKey(env, request) {
  const u = await requireUser(env, request);
  await rateLimit(env, `apikey:${u.id}`, 10, 36e5);
  const key = `vy_live_${randomToken(32)}`;
  await env.DB.batch([
    env.DB.prepare("UPDATE api_keys SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").bind(nowIso(), u.id),
    env.DB.prepare("INSERT INTO api_keys (id, user_id, prefix, key_hash) VALUES (?,?,?,?)").bind(newId(), u.id, key.slice(0, 16), await sha256Hex(key))
  ]);
  return json({ key, prefix: key.slice(0, 16) });
}
async function revokeApiKey(env, request) {
  const u = await requireUser(env, request);
  await env.DB.prepare("UPDATE api_keys SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").bind(nowIso(), u.id).run();
  return json({ ok: true });
}
async function setWebhook(env, request) {
  const u = await requireUser(env, request);
  const b = await readJson(request);
  const raw = str(b.url, { max: 500 });
  if (!raw) {
    await env.DB.prepare("UPDATE users SET webhook_url = NULL, webhook_secret = NULL WHERE id = ?").bind(u.id).run();
    return json({ url: null, secret: null });
  }
  const url = safeWebhookUrl(raw);
  const secret = b.rotate || !u.webhook_secret ? `whsec_${randomToken(24)}` : u.webhook_secret;
  await env.DB.prepare("UPDATE users SET webhook_url = ?, webhook_secret = ? WHERE id = ?").bind(url, secret, u.id).run();
  return json({ url, secret });
}
async function follow(env, request, targetId, on) {
  const u = await requireUser(env, request);
  if (targetId === u.id) throw bad("You can't follow yourself");
  if (on) {
    const t = await env.DB.prepare("SELECT id FROM users WHERE id = ? AND deleted_at IS NULL").bind(targetId).first();
    if (!t) throw notFound("User not found");
    await env.DB.prepare("INSERT OR IGNORE INTO follows (follower_id, following_id) VALUES (?,?)").bind(u.id, targetId).run();
  } else {
    await env.DB.prepare("DELETE FROM follows WHERE follower_id = ? AND following_id = ?").bind(u.id, targetId).run();
  }
  return json({ ok: true, following: on });
}
var ownerView = (r) => ({
  id: r.user_id,
  business_name: r.owner_business || r.owner_name || "User",
  avatar: r.owner_avatar,
  avatar_url: mediaUrl(r.owner_avatar_key),
  ref_code: r.owner_ref,
  username: r.owner_username || null,
  plans: r.owner_plans || 0,
  plan_id: r.owner_plan || null
});
var OWNER_COLS = `o.business_name AS owner_business, o.full_name AS owner_name, o.avatar AS owner_avatar,
  o.avatar_key AS owner_avatar_key, o.ref_code AS owner_ref, o.username AS owner_username,
  (SELECT COUNT(*) FROM items WHERE user_id = o.id AND type = 'sub' AND profile_plan = 1 AND deleted_at IS NULL AND hidden = 0) AS owner_plans,
  (SELECT id FROM items WHERE user_id = o.id AND type = 'sub' AND profile_plan = 1 AND deleted_at IS NULL AND hidden = 0 ORDER BY profile_plan DESC, amount_minor LIMIT 1) AS owner_plan`;
var postView = (r) => ({ ...itemView(r), source: void 0, note: void 0, owner: ownerView(r) });
var PAGE = 20;
async function feed(env, request) {
  const u = await requireUser(env, request);
  const before = String(new URL(request.url).searchParams.get("before") || "9999").slice(0, 40);
  const [following, rows] = await env.DB.batch([
    env.DB.prepare("SELECT COUNT(*) AS n FROM follows WHERE follower_id = ?").bind(u.id),
    env.DB.prepare(
      `SELECT i.*, ${OWNER_COLS}
       FROM follows f JOIN items i ON i.user_id = f.following_id JOIN users o ON o.id = i.user_id
       WHERE f.follower_id = ? AND (i.type = 'col' OR (i.type = 'sub' AND i.is_private = 0 AND i.hidden = 0 AND i.profile_plan = 0)) AND i.deleted_at IS NULL AND i.created_at < ?
         AND (i.expires_at IS NULL OR i.expires_at > ?) AND o.suspended = 0 AND o.deleted_at IS NULL
       ORDER BY i.created_at DESC LIMIT ?`
    ).bind(u.id, before, nowIso(), PAGE)
  ]);
  const items = await markSubscribed(env, u, await gateItems(env, u, await socialCounts(env, rows.results.map(postView), u.id), (v) => v.owner.id));
  return json({
    following_count: following.results[0].n,
    items,
    next: items.length === PAGE ? items[items.length - 1].created_at : null
  });
}
async function explore(env, request) {
  const viewer = await getSessionUser(env, request);
  const page2 = Math.min(Math.max(parseInt(new URL(request.url).searchParams.get("page") || "0", 10) || 0, 0), 20);
  const since = new Date(Date.now() - 30 * 864e5).toISOString();
  const fresh = new Date(Date.now() - 14 * 864e5).toISOString();
  // Discover = people you don't follow yet. New accounts (joined in the last 14 days) and new posts come first.
  const run = (hideFollowed) => env.DB.prepare(
    `SELECT * FROM (
       SELECT i.*, ${OWNER_COLS}, COALESCE(s.n, 0) AS sales, (o.created_at > ?5) AS new_owner,
              ROW_NUMBER() OVER (PARTITION BY i.user_id ORDER BY i.created_at DESC) AS rn
       FROM items i JOIN users o ON o.id = i.user_id
       LEFT JOIN (SELECT item_id, COUNT(*) AS n FROM transactions WHERE status = 'succeeded' AND created_at > ?1 GROUP BY item_id) s
              ON s.item_id = i.id
       WHERE (i.type = 'col' OR (i.type = 'sub' AND i.is_private = 0 AND i.hidden = 0 AND i.profile_plan = 0)) AND i.image_key IS NOT NULL AND i.deleted_at IS NULL
         AND o.suspended = 0 AND o.deleted_at IS NULL AND i.user_id != ?2
         ${hideFollowed ? "AND NOT EXISTS (SELECT 1 FROM follows f WHERE f.follower_id = ?2 AND f.following_id = i.user_id)" : ""}
     ) WHERE rn <= 2
     ORDER BY rn ASC, new_owner DESC, (created_at > ?5) DESC, sales DESC, created_at DESC LIMIT ?3 OFFSET ?4`
  ).bind(since, viewer?.id || "", PAGE, page2 * PAGE, fresh).all();
  let { results } = await run(!!viewer);
  // Following everyone already? Show everything rather than an empty page.
  if (viewer && !results.length && page2 === 0) ({ results } = await run(false));
  return json({ items: await markSubscribed(env, viewer, await gateItems(env, viewer, await socialCounts(env, results.map(postView), viewer?.id), (v) => v.owner.id)), next: results.length === PAGE ? page2 + 1 : null });
}
async function suggested(env, request) {
  const viewer = await getSessionUser(env, request);
  const { results } = await env.DB.prepare(
    `SELECT o.id AS user_id, ${OWNER_COLS}, o.bio, o.created_at AS joined,
       (SELECT COUNT(*) FROM follows WHERE following_id = o.id) AS followers,
       (SELECT image_key FROM items WHERE user_id = o.id AND type = 'col' AND image_key IS NOT NULL AND fans_only = 0 AND deleted_at IS NULL
          ORDER BY created_at DESC LIMIT 1) AS cover_key
     FROM users o
     WHERE o.suspended = 0 AND o.deleted_at IS NULL AND o.id != ?1
       AND (o.avatar_key IS NOT NULL OR o.avatar IS NOT NULL OR EXISTS (SELECT 1 FROM items i WHERE i.user_id = o.id AND (i.type = 'col' OR (i.type = 'sub' AND i.is_private = 0 AND i.hidden = 0 AND i.profile_plan = 0)) AND i.deleted_at IS NULL))
       AND NOT EXISTS (SELECT 1 FROM follows WHERE follower_id = ?1 AND following_id = o.id)
     ORDER BY (o.created_at > ?2) DESC, (cover_key IS NOT NULL) DESC, o.created_at DESC, followers DESC LIMIT 12`
  ).bind(viewer?.id || "", new Date(Date.now() - 14 * 864e5).toISOString()).all();
  return json({ accounts: results.map((r) => ({ ...ownerView(r), bio: r.bio, followers: r.followers, cover: mediaUrl(r.cover_key), is_new: r.joined > new Date(Date.now() - 14 * 864e5).toISOString() })) });
}
async function publicItem(env, request, id) {
  const i = await env.DB.prepare(
    `SELECT i.*, u.business_name, u.full_name, u.avatar, u.avatar_key, u.ref_code, u.username, u.stripe_account_id AS seller_acct, u.stripe_payouts_ready AS seller_ready, u.payout_mode AS seller_mode FROM items i JOIN users u ON u.id = i.user_id
     WHERE i.id = ? AND i.deleted_at IS NULL AND u.suspended = 0 AND u.deleted_at IS NULL`
  ).bind(String(id).slice(0, 64)).first();
  if (!i) throw notFound("This link may have been removed.");
  const business = i.business_name || i.full_name || "GalaxyVy";
  const viewer = await getSessionUser(env, request);
  const [followers, isFollowing] = await env.DB.batch([
    env.DB.prepare("SELECT COUNT(*) AS n FROM follows WHERE following_id = ?").bind(i.user_id),
    env.DB.prepare("SELECT COUNT(*) AS n FROM follows WHERE follower_id = ? AND following_id = ?").bind(viewer?.id || "", i.user_id)
  ]);
  const [item] = await gateItems(env, viewer, [{ ...itemView(i), source: void 0 }], () => i.user_id);
  const sellerPlans = await plansOf(env, i.user_id);
  const isFan = viewer && viewer.id !== i.user_id && sellerPlans.length ? (await fanOf(env, viewer, [i.user_id])).has(i.user_id) : false;
  const fanStuff = i.is_post ? { plans: i.fans_only ? sellerPlans : [], can_view: !item.locked, viewer_email_verified: viewer ? !!viewer.email_verified : null } : {};
  return json({
    item,
    ...fanStuff,
    business,
    seller: {
      id: i.user_id,
      name: business,
      avatar: i.avatar,
      avatar_url: mediaUrl(i.avatar_key),
      ref_code: i.ref_code,
      username: i.username || null,
      followers: followers.results[0].n,
      is_following: !!isFollowing.results[0].n,
      is_me: viewer?.id === i.user_id,
      can_pay: canSell(env, connectOn(env) && i.seller_acct && !i.seller_ready
        ? await syncConnect(env, await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(i.user_id).first())
        : { stripe_account_id: i.seller_acct, stripe_payouts_ready: i.seller_ready, payout_mode: i.seller_mode }),
      plans: sellerPlans.length,
      plan_id: sellerPlans[0]?.id || null,
      is_subscriber: isFan
    }
  });
}
async function publicProfile(env, request, code) {
  const p = await env.DB.prepare(
    `SELECT id, full_name, business_name, avatar, avatar_key, bio, ref_code, username FROM users
     WHERE (ref_code = ?1 OR username = ?2) AND deleted_at IS NULL AND suspended = 0 LIMIT 1`
  ).bind(String(code).toUpperCase().slice(0, 12), String(code).toLowerCase().slice(0, 30)).first();
  if (!p) throw notFound("Profile not found");
  const viewer = await getSessionUser(env, request);
  const q = (sql, ...a) => env.DB.prepare(sql).bind(...a);
  const [items, followers, following, isFollowing] = await env.DB.batch([
    q(`SELECT * FROM items i WHERE user_id = ? AND (i.type = 'col' OR (i.type = 'sub' AND i.is_private = 0 AND i.hidden = 0 AND i.profile_plan = 0)) AND deleted_at IS NULL
         AND (expires_at IS NULL OR expires_at > ?) ORDER BY created_at DESC LIMIT 100`, p.id, nowIso()),
    q("SELECT COUNT(*) AS n FROM follows WHERE following_id = ?", p.id),
    q("SELECT COUNT(*) AS n FROM follows WHERE follower_id = ?", p.id),
    q("SELECT COUNT(*) AS n FROM follows WHERE follower_id = ? AND following_id = ?", viewer?.id || "", p.id)
  ]);
  const { avatar_key, ...profile } = p;
  const views = await gateItems(env, viewer, items.results.map((i) => ({ ...itemView(i), source: void 0 })), () => p.id);
  const plans = await plansOf(env, p.id);
  const fan = viewer && viewer.id !== p.id && plans.length ? (await fanOf(env, viewer, [p.id])).has(p.id) : false;
  return json({
    profile: { ...profile, avatar_url: mediaUrl(avatar_key) },
    items: views,
    plans,
    is_subscriber: fan,
    locked_posts: items.results.filter((i) => i.fans_only).length,
    followers: followers.results[0].n,
    following: following.results[0].n,
    is_following: !!isFollowing.results[0].n,
    is_me: viewer?.id === p.id
  });
}
function publicConfig(env) {
  return json({
    stripe_publishable_key: env.STRIPE_PUBLISHABLE_KEY || null,
    google_enabled: !!(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET),
    fee_pct: feeBps(env) / 100,
    profile_sub_fee_pct: profileSubFeeBps(env) / 100,
    turnstile_site_key: env.TURNSTILE_SECRET_KEY ? env.TURNSTILE_SITE_KEY || null : null,
    referral_pct: parseInt(env.REFERRAL_BPS || "100", 10) / 100,
    min_payment: parseFloat(env.MIN_PAYMENT || "3"),
    min_withdraw: { bank: parseFloat(env.MIN_WITHDRAW_BANK || "100") },
    hold_days: holdDays(env),
    new_account_hold_days: parseFloat(env.NEW_ACCOUNT_HOLD_DAYS || "14"),
    currencies: CURRENCIES,
    currency_scale: CUR_SCALE
  });
}
async function apiUser(env, request) {
  const m = (request.headers.get("Authorization") || "").match(/^Bearer\s+(vy_live_[A-Za-z0-9_-]{20,80})$/);
  if (!m) throw unauthorized("Missing or invalid API key");
  const row = await env.DB.prepare(
    `SELECT u.*, k.id AS key_id FROM api_keys k JOIN users u ON u.id = k.user_id
     WHERE k.key_hash = ? AND k.revoked_at IS NULL AND u.suspended = 0 AND u.deleted_at IS NULL`
  ).bind(await sha256Hex(m[1])).first();
  if (!row) throw unauthorized("Missing or invalid API key");
  await rateLimit(env, `api:${row.key_id}`, 120, 6e4);
  await env.DB.prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?").bind(nowIso(), row.key_id).run();
  return row;
}
async function apiV1(env, request, path) {
  const u = await apiUser(env, request);
  const base2 = appUrl(env, request);
  if (request.method === "GET" && path === "/api/v1/balance") {
    const b = await balances(env, u.id);
    return json({ balances: sumsToMajor(b.available), available: sumsToMajor(b.available), on_hold: sumsToMajor(b.held), hold_days: holdDays(env) });
  }
  if (request.method === "GET" && path === "/api/v1/transactions") {
    const limit = Math.min(Math.max(parseInt(new URL(request.url).searchParams.get("limit") || "50", 10) || 50, 1), 200);
    const { results } = await env.DB.prepare("SELECT * FROM transactions WHERE owner_id = ? ORDER BY created_at DESC LIMIT ?").bind(u.id, limit).all();
    return json({ transactions: results.map(txnView) });
  }
  if (request.method === "POST" && (path === "/api/v1/collections" || path === "/api/v1/links")) {
    const b = await readJson(request);
    const type = path.endsWith("collections") ? "col" : "lnk";
    const item = await createItemFor(env, u.id, { ...b, type }, "api");
    return json({ ...itemView(item), url: `${base2}/?pay=${type}:${item.id}` }, 201);
  }
  throw notFound("Unknown API endpoint");
}

// src/payouts.js

// src/account.js
async function checkPassword(env, u, password) {
  if (!u.password_hash) throw bad('Your account uses Google sign-in. Use "Forgot password" on the sign-in page to set a password first.', "no_password");
  await rateLimit(env, `pw-check:${u.id}`, 10, 9e5);
  if (!await verifyPassword(String(password || ""), u.password_hash)) throw bad("Your current password is wrong", "bad_password");
}
async function changePassword(env, request) {
  const u = await requireUser(env, request);
  const b = await readJson(request);
  if (u.password_hash) await checkPassword(env, u, b.current_password);
  const pw = String(b.new_password || "");
  if (pw.length < 8) throw bad("New password must be 8+ characters");
  if (pw.length > 200) throw bad("Password is too long");
  await env.DB.batch([
    env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(await hashPassword(pw), u.id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(u.id)
  ]);
  await audit(env, u.id, "password_change", u.id);
  if (u.email) await sendEmail(env, { to: u.email, subject: "Your GalaxyVy password was changed", text: "Your password was just changed. If this wasn't you, reset your password now and contact support." });
  return json({ ok: true }, 200, { "Set-Cookie": await createSession(env, u.id) });
}
async function changeEmail(env, request, ctx) {
  const u = await requireUser(env, request);
  const b = await readJson(request);
  await checkPassword(env, u, b.password);
  const email = emailOf(b.email);
  if (email === String(u.email).toLowerCase()) throw bad("That is already your email");
  const taken = await env.DB.prepare("SELECT 1 FROM users WHERE email = ?").bind(email).first();
  if (taken) throw bad("Another account already uses that email");
  await env.DB.prepare("UPDATE users SET email = ?, email_verified = 0, google_sub = NULL WHERE id = ?").bind(email, u.id).run();
  await audit(env, u.id, "email_change", u.id, { from: u.email, to: email });
  ctx.waitUntil(sendEmail(env, { to: u.email, subject: "Your GalaxyVy email was changed", text: `Your account email was changed to ${email}. If this wasn't you, contact support right away.` }));
  ctx.waitUntil(sendVerification(env, request, { id: u.id, email }));
  const fresh = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(u.id).first();
  return json({ user: selfView(env, fresh) });
}
async function updateSettings(env, request) {
  const u = await requireUser(env, request);
  const b = await readJson(request);
  if ("notify_sales" in b) await env.DB.prepare("UPDATE users SET notify_sales = ? WHERE id = ?").bind(b.notify_sales ? 1 : 0, u.id).run();
  return json({ ok: true });
}
async function logoutAll(env, request) {
  const u = await requireUser(env, request);
  await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(u.id).run();
  return json({ ok: true }, 200, { "Set-Cookie": clearSessionCookie() });
}
async function deleteAccount(env, request, ctx) {
  const u = await requireUser(env, request);
  const b = await readJson(request);
  if (u.password_hash) await checkPassword(env, u, b.password);
  else if (b.confirm !== "DELETE") throw bad("Type DELETE to confirm");
  const [bal, open] = await env.DB.batch([
    env.DB.prepare(`SELECT currency, SUM(amt) AS b FROM (
        SELECT currency, amount_minor AS amt FROM ledger WHERE user_id = ?1
        UNION ALL SELECT currency, -amount_minor FROM withdrawals WHERE user_id = ?1 AND status != 'rejected'
      ) GROUP BY currency HAVING b > 0`).bind(u.id),
    env.DB.prepare("SELECT COUNT(*) AS n FROM withdrawals WHERE user_id = ? AND status IN ('pending','approved')").bind(u.id)
  ]);
  if (bal.results.length) throw forbidden("You still have money in your balance. Withdraw it first (pending money becomes available after the hold).");
  if (open.results[0].n) throw forbidden("You have a withdrawal in progress. Wait until it is paid, then delete your account.");
  const { results: subs } = await env.DB.prepare("SELECT * FROM subscriptions WHERE owner_id = ? AND status IN ('active','past_due')").bind(u.id).all();
  for (const s of subs) await cancelAtProvider(env, s, "Merchant closed their account").catch((e) => console.error("cancel on delete", e));
  const now = nowIso();
  await env.DB.batch([
    env.DB.prepare(`UPDATE users SET deleted_at = ?, suspended = 1, email = 'deleted+' || id || '@deleted.invalid', password_hash = NULL,
                    google_sub = NULL, full_name = 'Deleted user', business_name = '', bio = NULL, avatar = NULL,
                    webhook_url = NULL, webhook_secret = NULL WHERE id = ?`).bind(now, u.id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(u.id),
    env.DB.prepare("UPDATE api_keys SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").bind(now, u.id),
    env.DB.prepare("UPDATE items SET deleted_at = ? WHERE user_id = ? AND deleted_at IS NULL").bind(now, u.id),
    env.DB.prepare("DELETE FROM follows WHERE follower_id = ? OR following_id = ?").bind(u.id, u.id),
    env.DB.prepare("DELETE FROM likes WHERE user_id = ?").bind(u.id),
    env.DB.prepare("UPDATE comments SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE user_id = ? AND deleted_at IS NULL").bind(u.id),
    env.DB.prepare("UPDATE users SET username = NULL WHERE id = ?").bind(u.id)
  ]);
  await audit(env, u.id, "account_self_delete", u.id);
  return json({ ok: true }, 200, { "Set-Cookie": clearSessionCookie() });
}

// src/admin.js
var sums = (rows) => Object.fromEntries(rows.filter((r) => r.total).map((r) => [r.currency, toMajor(r.total, r.currency)]));
async function listWithdrawals(env, request) {
  await requireAdmin(env, request);
  const status = new URL(request.url).searchParams.get("status") || "pending";
  const where = ["pending", "approved", "completed", "rejected"].includes(status) ? "WHERE w.status = ?" : "";
  const stmt = env.DB.prepare(
    `SELECT w.*, u.full_name AS user_name, u.email AS user_email FROM withdrawals w JOIN users u ON u.id = w.user_id
     ${where} ORDER BY w.created_at DESC LIMIT 500`
  );
  const { results } = await (where ? stmt.bind(status) : stmt).all();
  return json({
    withdrawals: results.map((w) => ({
      id: w.id,
      user_name: w.user_name,
      user_email: w.user_email,
      currency: w.currency,
      amount: toMajor(w.amount_minor, w.currency),
      method: w.method,
      destination: w.destination,
      country: w.country,
      bank_details: w.bank_details ? JSON.parse(w.bank_details) : null,
      notes: w.notes,
      status: w.status,
      admin_note: w.admin_note,
      created_at: w.created_at,
      payout_status: w.payout_status,
      payout_error: w.payout_error,
      flag: w.flag || null
    }))
  });
}
var ALLOWED_FROM = { approved: ["pending"], rejected: ["pending", "approved"], completed: ["approved"] };
async function updateWithdrawal(env, request, id, ctx) {
  const admin = await requireAdmin(env, request);
  const b = await readJson(request);
  const from = ALLOWED_FROM[b.status];
  if (!from) throw bad("Invalid status");
  const note = str(b.note, { max: 300, field: "Note" }) || null;
  const r = await env.DB.prepare(
    `UPDATE withdrawals SET status = ?, admin_note = COALESCE(?, admin_note), updated_at = ?
     WHERE id = ? AND status IN (${from.map(() => "?").join(",")})
       AND (? != 'rejected' OR payout_status IS NULL OR payout_status IN ('FAILED','RETURNED','BLOCKED','REFUNDED','REVERSED','DENIED','CANCELED'))`
  ).bind(b.status, note, nowIso(), id, ...from, b.status).run();
  if (!r.meta.changes) throw bad("This request was already handled, or does not exist. Refresh the list.");
  // Once a bank transfer is paid or rejected, the full bank details are no longer needed: erase them, keep the masked destination
  if (b.status === "completed" || b.status === "rejected") await env.DB.prepare("UPDATE withdrawals SET bank_details = NULL WHERE id = ?").bind(id).run();
  const w = await env.DB.prepare("SELECT w.*, u.email FROM withdrawals w JOIN users u ON u.id = w.user_id WHERE w.id = ?").bind(id).first();
  if (w?.email) {
    const what = { approved: "was approved and will be sent soon", rejected: "was rejected and the money is back in your balance", completed: "has been paid" }[b.status];
    const subject = { approved: "Your withdrawal was approved", rejected: "Your withdrawal was rejected", completed: "Your withdrawal has been paid" }[b.status];
    ctx.waitUntil(sendEmail(env, {
      to: w.email,
      subject: `${subject}: ${money(w.amount_minor, w.currency)}`,
      text: `Your withdrawal of ${money(w.amount_minor, w.currency)} ${what}.${note ? `
Note: ${note}` : ""}`
    }));
  }
  await audit(env, admin.id, `withdrawal_${b.status}`, id, { note });
  return json({ ok: true });
}
async function listUsers(env, request) {
  await requireAdmin(env, request);
  const [users, bals, held] = await env.DB.batch([
    env.DB.prepare("SELECT id, email, email_verified, full_name, business_name, ref_code, referrer_id, is_admin, suspended, hold_days, created_at, kyc_status, kyc_verified_at, kyc_error FROM users WHERE deleted_at IS NULL ORDER BY created_at DESC LIMIT 1000"),
    env.DB.prepare(`SELECT user_id, currency, SUM(amt) AS total FROM (
        SELECT user_id, currency, amount_minor AS amt FROM ledger WHERE available_at IS NULL OR available_at <= ?1
        UNION ALL SELECT user_id, currency, -amount_minor FROM withdrawals WHERE status != 'rejected'
      ) GROUP BY user_id, currency`).bind(nowIso()),
    env.DB.prepare(`SELECT user_id, currency, SUM(amount_minor) AS total FROM ledger WHERE available_at > ?1 GROUP BY user_id, currency`).bind(nowIso())
  ]);
  const heldBy = {};
  for (const r of held.results) (heldBy[r.user_id] ||= []).push(r);
  const byUser = {};
  for (const r of bals.results) (byUser[r.user_id] ||= []).push(r);
  return json({
    users: users.results.map((u) => ({
      ...u,
      email_verified: !!u.email_verified,
      suspended: !!u.suspended,
      is_admin: isAdmin(env, u),
      balances: sums(byUser[u.id] || []),
      held: sums(heldBy[u.id] || []),
      hold_days: holdDaysFor(env, u),
      hold_override: u.hold_days
    }))
  });
}
// ── Reports: anyone logged in can report a post or a profile; admins review them
var REPORT_REASONS = { spam: "Spam or misleading", scam: "Scam or fraud", nudity: "Nudity or sexual content", underage: "Involves a minor", violence: "Violence or threats", hate: "Hate or harassment", copyright: "Stolen content / copyright", illegal: "Illegal goods or services", other: "Something else" };
async function createReport(env, request, ctx) {
  const u = await requireUser(env, request);
  await rateLimit(env, `report:${u.id}`, 20, 36e5);
  const b = await readJson(request);
  const reason = String(b.reason || "");
  if (!REPORT_REASONS[reason]) throw bad("Choose a reason");
  const details = str(b.details, { max: 500, field: "Details" }) || null;
  let target_type, target_id, owner_id, label;
  if (b.item_id) {
    const i = await env.DB.prepare("SELECT i.id, i.user_id, i.name, i.description, i.is_post FROM items i WHERE i.id = ? AND i.deleted_at IS NULL").bind(String(b.item_id).slice(0, 64)).first();
    if (!i) throw notFound("Post not found");
    target_type = "item"; target_id = i.id; owner_id = i.user_id; label = i.is_post ? (i.description || "a post").slice(0, 80) : i.name;
  } else if (b.user_id) {
    const o = await env.DB.prepare("SELECT id, business_name, full_name FROM users WHERE id = ? AND deleted_at IS NULL").bind(String(b.user_id).slice(0, 64)).first();
    if (!o) throw notFound("Profile not found");
    target_type = "user"; target_id = o.id; owner_id = o.id; label = o.business_name || o.full_name;
  } else throw bad("Nothing to report");
  if (owner_id === u.id) throw bad("You can't report yourself");
  const before = await env.DB.prepare("SELECT COUNT(*) AS n FROM reports WHERE target_type = ? AND target_id = ? AND status = 'open'").bind(target_type, target_id).first();
  try {
    await env.DB.prepare("INSERT INTO reports (id, reporter_id, target_type, target_id, owner_id, reason, details) VALUES (?,?,?,?,?,?,?)").bind(newId(), u.id, target_type, target_id, owner_id, reason, details).run();
  } catch (e) {
    if (/UNIQUE/i.test(String(e && e.message))) return json({ ok: true, already: true });
    throw e;
  }
  // Tell the admins the first time something is reported (and every time a minor is involved)
  if ((!before.n || reason === "underage") && env.ADMIN_EMAILS) {
    const app = env.APP_URL || "";
    for (const to of env.ADMIN_EMAILS.split(",").map((x) => x.trim()).filter(Boolean)) {
      ctx.waitUntil(sendEmail(env, {
        to,
        subject: `${reason === "underage" ? "🚨 URGENT " : "⚑ "}Report: ${REPORT_REASONS[reason]}`,
        text: [`A ${target_type === "item" ? "post" : "profile"} was reported on GalaxyVy.`, "", `Reason: ${REPORT_REASONS[reason]}`, `What: ${label}`, details ? `Details: ${details}` : "", "", `Review it in Admin → Reports: ${app}/`].filter((x) => x !== "").join("\n")
      }).catch(() => {}));
    }
  }
  return json({ ok: true });
}
async function listReports(env, request) {
  await requireAdmin(env, request);
  const url = new URL(request.url);
  const open = url.searchParams.get("status") !== "closed";
  const { results } = await env.DB.prepare(
    `SELECT r.target_type, r.target_id, r.owner_id, COUNT(*) AS n, MIN(r.created_at) AS first_at, MAX(r.created_at) AS last_at,
            MAX(r.resolved_at) AS resolved_at, MAX(r.status) AS status,
            GROUP_CONCAT(r.reason) AS reasons, GROUP_CONCAT(COALESCE(r.details, ''), char(30)) AS details,
            o.business_name, o.full_name, o.email, o.suspended, o.ref_code, o.username,
            i.name AS item_name, i.type AS item_type, i.description AS item_desc, i.image_key, i.is_post, i.fans_only, i.deleted_at AS item_deleted
       FROM reports r JOIN users o ON o.id = r.owner_id
       LEFT JOIN items i ON r.target_type = 'item' AND i.id = r.target_id
      WHERE ${open ? "r.status = 'open'" : "r.status != 'open'"}
      GROUP BY r.target_type, r.target_id
      ORDER BY ${open ? "SUM(r.reason = 'underage') DESC, n DESC, last_at DESC" : "resolved_at DESC"} LIMIT 200`
  ).all();
  const openCount = await env.DB.prepare("SELECT COUNT(DISTINCT target_type || ':' || target_id) AS n FROM reports WHERE status = 'open'").first();
  return json({
    open_count: openCount.n,
    reasons: REPORT_REASONS,
    reports: results.map((r) => {
      const counts = {};
      for (const x of String(r.reasons || "").split(",")) if (x) counts[x] = (counts[x] || 0) + 1;
      return {
        target_type: r.target_type, target_id: r.target_id, owner_id: r.owner_id, count: r.n,
        first_at: r.first_at, last_at: r.last_at, resolved_at: r.resolved_at, status: r.status,
        reasons: counts, details: String(r.details || "").split("\u001e").filter(Boolean).slice(0, 10),
        owner: { name: r.business_name || r.full_name, email: r.email, suspended: !!r.suspended, ref_code: r.ref_code, username: r.username },
        item: r.target_type === "item" ? {
          name: r.item_name, type: r.item_type, description: r.item_desc, is_post: !!r.is_post, fans_only: !!r.fans_only, removed: !!r.item_deleted,
          image_url: r.image_key ? (POST_KEY_RE.test(r.image_key) ? `/api/posts/${r.target_id}/photo` : mediaUrl(r.image_key)) : null
        } : null
      };
    })
  });
}
async function resolveReport(env, request, type, id) {
  const admin = await requireAdmin(env, request);
  const b = await readJson(request);
  const action = String(b.action || "");
  if (!["remove", "suspend", "dismiss"].includes(action)) throw bad("Unknown action");
  if (!["item", "user"].includes(type)) throw notFound();
  const tid = String(id).slice(0, 64);
  const r = await env.DB.prepare("SELECT owner_id FROM reports WHERE target_type = ? AND target_id = ? LIMIT 1").bind(type, tid).first();
  if (!r) throw notFound("Report not found");
  const now = nowIso();
  const stmts = [];
  if (action === "remove" && type === "item") stmts.push(env.DB.prepare("UPDATE items SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL").bind(now, tid));
  if (action === "suspend" || (action === "remove" && type === "user")) {
    if (r.owner_id === admin.id) throw bad("You can't suspend yourself");
    stmts.push(env.DB.prepare("UPDATE users SET suspended = 1 WHERE id = ?").bind(r.owner_id));
    stmts.push(env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(r.owner_id));
  }
  const status = action === "dismiss" ? "dismissed" : action === "suspend" || type === "user" ? "suspended" : "removed";
  stmts.push(env.DB.prepare("UPDATE reports SET status = ?, resolved_at = ?, resolved_by = ? WHERE target_type = ? AND target_id = ? AND status = 'open'").bind(status, now, admin.id, type, tid));
  await env.DB.batch(stmts);
  await audit(env, admin.id, "report_" + action, `${type}:${tid}`);
  return json({ ok: true, status });
}
async function setSuspended(env, request, id) {
  const admin = await requireAdmin(env, request);
  const b = await readJson(request);
  if (id === admin.id) throw bad("You can't suspend yourself");
  const on = !!b.suspended;
  const stmts = [env.DB.prepare("UPDATE users SET suspended = ? WHERE id = ?").bind(on ? 1 : 0, id)];
  if (on) stmts.push(env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(id));
  await env.DB.batch(stmts);
  await audit(env, admin.id, on ? "user_suspend" : "user_unsuspend", id);
  return json({ ok: true });
}
async function setHold(env, request, id) {
  const admin = await requireAdmin(env, request);
  const b = await readJson(request);
  let days = null;
  if (b.days !== null && b.days !== "" && b.days !== void 0) {
    days = Number(b.days);
    if (!Number.isInteger(days) || days < 0 || days > 180) throw bad("Hold must be a whole number of days between 0 and 180");
  }
  const r = await env.DB.prepare("UPDATE users SET hold_days = ? WHERE id = ? AND deleted_at IS NULL").bind(days, id).run();
  if (!r.meta.changes) throw notFound("User not found");
  await audit(env, admin.id, "hold_change", id, { days });
  return json({ ok: true });
}
async function adjustBalance(env, request, id) {
  const admin = await requireAdmin(env, request);
  const b = await readJson(request);
  const currency = cleanCurrency(b.currency);
  const amount = toMinor(b.amount, currency);
  if (!amount) throw bad("Enter a non-zero amount");
  const note = str(b.note, { max: 300, required: true, field: "Reason" });
  const u = await env.DB.prepare("SELECT id FROM users WHERE id = ? AND deleted_at IS NULL").bind(id).first();
  if (!u) throw notFound("User not found");
  await env.DB.prepare("INSERT INTO ledger (id, user_id, currency, amount_minor, kind, note, created_by) VALUES (?,?,?,?,'adjustment',?,?)").bind(newId(), id, currency, amount, note, admin.id).run();
  await audit(env, admin.id, "balance_adjust", id, { currency, amount: toMajor(amount, currency), note });
  return json({ ok: true });
}
async function deleteUser(env, request, id) {
  const admin = await requireAdmin(env, request);
  if (id === admin.id) throw bad("You can't delete yourself");
  const now = nowIso();
  await env.DB.batch([
    env.DB.prepare(`UPDATE users SET deleted_at = ?, suspended = 1, email = 'deleted+' || id || '@deleted.invalid', password_hash = NULL,
                    google_sub = NULL, full_name = 'Deleted user', business_name = '', bio = NULL, avatar = NULL,
                    webhook_url = NULL, webhook_secret = NULL WHERE id = ? AND deleted_at IS NULL`).bind(now, id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(id),
    env.DB.prepare("UPDATE api_keys SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").bind(now, id),
    env.DB.prepare("UPDATE items SET deleted_at = ? WHERE user_id = ? AND deleted_at IS NULL").bind(now, id),
    env.DB.prepare("DELETE FROM follows WHERE follower_id = ? OR following_id = ?").bind(id, id),
    env.DB.prepare("DELETE FROM likes WHERE user_id = ?").bind(id),
    env.DB.prepare("UPDATE comments SET deleted_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE user_id = ? AND deleted_at IS NULL").bind(id),
    env.DB.prepare("UPDATE users SET username = NULL WHERE id = ?").bind(id)
  ]);
  await audit(env, admin.id, "user_delete", id);
  return json({ ok: true });
}
async function listTransactions(env, request) {
  await requireAdmin(env, request);
  const { results } = await env.DB.prepare(
    `SELECT t.*, u.full_name, u.email FROM transactions t JOIN users u ON u.id = t.owner_id ORDER BY t.created_at DESC LIMIT 300`
  ).all();
  return json({
    transactions: results.map((t) => ({
      id: t.id,
      created_at: t.created_at,
      user: t.full_name || t.email,
      description: t.description,
      currency: t.currency,
      gross_amount: toMajor(t.gross_minor, t.currency),
      fee_amount: toMajor(t.fee_minor, t.currency),
      net_amount: toMajor(t.net_minor, t.currency),
      referral_amount: toMajor(t.referral_minor, t.currency),
      payment_method: "Card",
      status: t.status
    }))
  });
}
async function stats(env, request) {
  await requireAdmin(env, request);
  const since = /* @__PURE__ */ new Date();
  since.setUTCMonth(since.getUTCMonth() - 5, 1);
  since.setUTCHours(0, 0, 0, 0);
  const q = (sql) => env.DB.prepare(sql);
  const [vol, wds, users, monthly, top] = await env.DB.batch([
    q(`SELECT currency, COUNT(*) AS n, SUM(gross_minor) AS gross, SUM(fee_minor) AS fees, SUM(referral_minor) AS refs,
         COUNT(DISTINCT owner_id) AS sellers FROM transactions GROUP BY currency`),
    q(`SELECT currency, status, SUM(amount_minor) AS total FROM withdrawals GROUP BY currency, status`),
    q(`SELECT COUNT(*) AS total, SUM(referrer_id IS NOT NULL) AS referred,
         (SELECT COUNT(DISTINCT user_id) FROM api_keys WHERE revoked_at IS NULL) AS api_users
       FROM users WHERE deleted_at IS NULL`),
    env.DB.prepare(`SELECT substr(created_at, 1, 7) AS month, currency, SUM(fee_minor) AS fees FROM transactions
       WHERE created_at >= ? GROUP BY month, currency ORDER BY month`).bind(since.toISOString()),
    q(`SELECT u.full_name, u.business_name, u.email, l.currency, SUM(l.amount_minor) AS earned FROM ledger l
       JOIN users u ON u.id = l.user_id WHERE l.kind IN ('sale','refund') GROUP BY l.user_id, l.currency ORDER BY earned DESC LIMIT 5`)
  ]);
  const by = (rows, f) => Object.fromEntries(rows.map((r) => [r.currency, toMajor(r[f] || 0, r.currency)]));
  const wdBy = (status) => Object.fromEntries(wds.results.filter((w) => w.status === status).map((w) => [w.currency, toMajor(w.total, w.currency)]));
  return json({
    volume: by(vol.results, "gross"),
    fees: by(vol.results, "fees"),
    referral_paid: by(vol.results, "refs"),
    txn_count: vol.results.reduce((a, r) => a + r.n, 0),
    active_sellers: vol.results.reduce((a, r) => Math.max(a, r.sellers), 0),
    pending_payouts: wdBy("pending"),
    approved_payouts: wdBy("approved"),
    paid_out: wdBy("completed"),
    users: users.results[0].total,
    referred_users: users.results[0].referred || 0,
    api_users: users.results[0].api_users || 0,
    monthly_fees: monthly.results.map((m) => ({ month: m.month, currency: m.currency, fees: toMajor(m.fees, m.currency) })),
    top_earners: top.results.map((t) => ({ name: t.business_name || t.full_name || t.email, currency: t.currency, earned: toMajor(t.earned, t.currency) }))
  });
}

// src/seo.js
var SYMBOL = { USD: "$", EUR: "\u20AC", GBP: "\xA3", AUD: "A$", CAD: "C$", SGD: "S$", JPY: "\xA5", MXN: "MX$", HKD: "HK$" };
var price = (minor, cur) => {
  const v = toMajor(minor, cur);
  return (SYMBOL[cur] || cur + " ") + (isZeroDecimal(cur) ? Math.round(v).toLocaleString("en-US") : v.toFixed(2));
};
var esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
var clip = (s, n) => {
  s = String(s || "").replace(/\s+/g, " ").trim();
  return s.length > n ? s.slice(0, n - 1) + "\u2026" : s;
};
var CYCLE = { WEEKLY: "week", MONTHLY: "month", QUARTERLY: "quarter", ANNUALLY: "year" };
var base = (env, url) => (env.APP_URL || url.origin).replace(/\/$/, "");
var PAGE_PATH = /^\/[A-Za-z0-9_]{3,30}\/?$/;
var profileUrl = (b, p) => p.username ? `${b}/${p.username}` : `${b}/?u=${p.ref_code}`;
var HOME = {
  title: "GalaxyVy \u2014 Sell from Instagram, get paid with a link",
  description: "Pay links for your DMs, monthly fan subscriptions, digital downloads, shipping and dropshipping. Free to start, $0 a month: you only pay a fee when you sell."
};
async function metaFor(env, url) {
  const b = base(env, url);
  const pay = url.searchParams.get("pay");
  const path = url.pathname.replace(/\/$/, "").slice(1).toLowerCase();
  if (path === "help") return {
    title: "Help & FAQ | GalaxyVy",
    image: b + "/og-v3.png",
    bigImage: true,
    url: b + "/help",
    type: "website",
    description: "How GalaxyVy works: fees, payment hold, withdrawals, refunds, shipping, digital downloads, discount codes and referrals."
  };
  const byName = path && path !== "index.html" ? path : null;
  const u = url.searchParams.get("u") || byName;
  if (pay) {
    const [type, id] = pay.split(":");
    if (["col", "sub", "lnk"].includes(type) && id && id.length <= 64) {
      const i = await env.DB.prepare(
        `SELECT i.*, u.business_name, u.full_name, u.ref_code FROM items i JOIN users u ON u.id = i.user_id
         WHERE i.id = ? AND i.type = ? AND i.deleted_at IS NULL AND u.suspended = 0 AND u.deleted_at IS NULL`
      ).bind(id, type).first();
      if (i && i.is_post) {
        const seller = i.business_name || i.full_name || "a GalaxyVy seller";
        // Locked posts never show their photo or caption in previews
        if (i.fans_only) return { title: `Subscribers-only post | ${clip(seller, 50)}`, description: `Subscribe to ${seller} on GalaxyVy to see this post and all their subscriber-only posts.`, image: b + "/og-v3.png", bigImage: true, url: `${b}/?pay=col:${i.id}`, type: "article", noindex: true };
        const img = i.image_key ? `/api/posts/${i.id}/photo` : null;
        return { title: `${clip(i.description || "Post", 70)} | ${clip(seller, 40)}`, description: clip(`${i.description ? i.description + " — " : ""}A post by ${seller} on GalaxyVy.`, 200), image: img ? b + img : b + "/og-v3.png", bigImage: !!img, url: `${b}/?pay=col:${i.id}`, type: "article", noindex: false };
      }
      if (i) {
        const seller = i.business_name || i.full_name || "a GalaxyVy seller";
        const expired = !!(i.expires_at && new Date(i.expires_at) < /* @__PURE__ */ new Date());
        const amount = i.custom_amount ? "Any amount" : price(i.amount_minor + (i.ship_required ? i.ship_fee_minor : 0), i.currency);
        const per = i.type === "sub" ? ` / ${CYCLE[i.cycle] || "month"}` : "";
        const ship = i.ship_required ? i.ship_fee_minor ? " incl. shipping" : " \xB7 free shipping" : "";
        const img = mediaUrl(i.image_key);
        return {
          title: `${clip(i.name, 70)} \u2014 ${amount}${per} | ${clip(seller, 40)}`,
          description: clip(`${i.description || i.note || ""}${i.description || i.note ? " \u2014 " : ""}Pay ${seller} ${amount}${per}${ship} securely by card on GalaxyVy.`, 200),
          image: img ? b + img : b + "/og-v3.png",
          bigImage: !!img,
          url: `${b}/?pay=${type}:${i.id}`,
          type: "product",
          // Pay links are often private invoices, and expired links are dead ends: keep both out of search
          noindex: i.type === "lnk" || !!i.is_private || !!i.hidden || expired,
          price: i.custom_amount ? null : { amount: toMajor(i.amount_minor, i.currency), currency: i.currency },
          seller
        };
      }
    }
    return { ...HOME, title: "Payment link not found | GalaxyVy", image: b + "/og-v3.png", url: b + "/", noindex: true };
  }
  if (u) {
    const code = String(u).toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 12);
    const p = await env.DB.prepare(
      `SELECT id, full_name, business_name, bio, avatar_key, ref_code, username,
         (SELECT COUNT(*) FROM items WHERE user_id = users.id AND type = 'col' AND deleted_at IS NULL) AS posts
       FROM users WHERE (ref_code = ?1 OR username = ?2) AND deleted_at IS NULL AND suspended = 0 LIMIT 1`
    ).bind(code, String(u).toLowerCase().slice(0, 30)).first();
    if (p) {
      const name = p.business_name || p.full_name || "GalaxyVy seller";
      const img = mediaUrl(p.avatar_key);
      return {
        title: `${clip(name, 60)} | GalaxyVy`,
        description: clip(p.bio ? `${p.bio} \u2014 Shop and pay ${name} on GalaxyVy.` : `Shop and pay ${name} by card on GalaxyVy.`, 200),
        image: img ? b + img : b + "/og-v3.png",
        bigImage: false,
        url: profileUrl(b, p),
        type: "profile",
        noindex: !p.posts
        // empty profiles add nothing to search
      };
    }
    return { ...HOME, title: "Profile not found | GalaxyVy", image: b + "/og-v3.png", url: b + "/", noindex: true };
  }
  const priv = ["reset", "verify", "cancel_sub", "ref", "kyc", "connect"].some((k) => url.searchParams.has(k));
  return { ...HOME, image: b + "/og-v3.png", bigImage: true, url: b + "/", type: "website", noindex: priv };
}
function tags(m) {
  const t = [
    `<meta name="description" content="${esc(m.description)}">`,
    `<link rel="canonical" href="${esc(m.url)}">`,
    `<meta name="robots" content="${m.noindex ? "noindex, nofollow" : "index, follow, max-image-preview:large"}">`,
    `<meta property="og:site_name" content="GalaxyVy">`,
    `<meta property="og:type" content="${esc(m.type || "website")}">`,
    `<meta property="og:title" content="${esc(m.title)}">`,
    `<meta property="og:description" content="${esc(m.description)}">`,
    `<meta property="og:url" content="${esc(m.url)}">`,
    `<meta property="og:image" content="${esc(m.image)}">`,
    `<meta property="og:image:alt" content="${esc(m.title)}">`,
    `<meta name="twitter:card" content="${m.bigImage ? "summary_large_image" : "summary"}">`,
    `<meta name="twitter:title" content="${esc(m.title)}">`,
    `<meta name="twitter:description" content="${esc(m.description)}">`,
    `<meta name="twitter:image" content="${esc(m.image)}">`,
    `<meta name="theme-color" content="#18181b">`
  ];
  if (m.price) {
    t.push(`<meta property="product:price:amount" content="${esc(m.price.amount)}">`, `<meta property="product:price:currency" content="${esc(m.price.currency)}">`);
    const ld = {
      "@context": "https://schema.org",
      "@type": "Product",
      name: m.title.split(" \u2014 ")[0],
      description: m.description,
      image: m.image,
      brand: { "@type": "Brand", name: m.seller },
      offers: { "@type": "Offer", price: String(m.price.amount), priceCurrency: m.price.currency, availability: "https://schema.org/InStock", url: m.url }
    };
    t.push(`<script type="application/ld+json">${JSON.stringify(ld).replace(/</g, "\\u003c")}</script>`);
  }
  return t.join("\n");
}
// Standalone /privacy and /terms pages (plain HTML, readable without JavaScript, e.g. by Google's OAuth review)
var POLICY_PATH = /^\/(privacy|terms|help)(?:-policy|-of-service)?(?:\.html)?\/?$/i;
async function policyPage(env, request, kind) {
  const url = new URL(request.url);
  const asset = await env.ASSETS.fetch(new Request(new URL("/", url), { method: "GET", headers: request.headers }));
  const src = await asset.text();
  const at = src.indexOf(`<div class="pol-page" id="pol-${kind}">`);
  const c0 = at < 0 ? -1 : src.indexOf('<div class="pol-content', at);
  const c1 = c0 < 0 ? -1 : src.indexOf('<div class="pol-footer">', c0);
  if (c1 < 0) return env.ASSETS.fetch(request);
  const body = src.slice(c0, c1).replace(/\son\w+="[^"]*"/g, "");
  const title = { privacy: "Privacy Policy", terms: "Terms of Service", help: "Help & FAQ" }[kind];
  const desc = kind === "help" ? "How GalaxyVy works: fees, payment hold, withdrawals, refunds, shipping, digital downloads, discount codes and referrals."
    : `GalaxyVy ${title}: how GalaxyVy (galaxyvy.com) works and handles your data.`;
  const home = base(env, url);
  const html = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title.replace("&", "&amp;")} – GalaxyVy</title>
<meta name="description" content="${desc}">
<meta property="og:title" content="${title.replace("&", "&amp;")} – GalaxyVy"><meta property="og:url" content="${home}/${kind}"><meta property="og:image" content="${home}/og.png">
<link rel="canonical" href="${home}/${kind}">
<link rel="icon" href="/favicon-32.png">
<style>
:root{--bg:#fff;--ink1:#111827;--ink2:#374151;--ink3:#6b7280;--acc:#2563eb;--bord:#e5e7eb;--al:#eff6ff}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--ink1:#f3f4f6;--ink2:#d1d5db;--ink3:#9ca3af;--acc:#60a5fa;--bord:#262a33;--al:#172033}}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif;background:var(--bg);color:var(--ink2)}
a{color:var(--acc)}
.pol-nav{display:flex;align-items:center;gap:1rem;padding:.9rem 1.3rem;border-bottom:1px solid var(--bord)}
.pol-nav a.logo{font-weight:800;letter-spacing:-.03em;color:var(--ink1);text-decoration:none;margin-right:auto}
.pol-nav span{font-size:.8rem;color:var(--ink3)}
.pol-content{max-width:740px;margin:0 auto;padding:2rem 1.4rem 4rem}
.pol-content h1{font-size:1.7rem;font-weight:800;letter-spacing:-.04em;color:var(--ink1);margin-bottom:.3rem}
.pol-content .pol-eff{font-size:.8rem;color:var(--ink3);margin-bottom:2rem;padding-bottom:1.1rem;border-bottom:1px solid var(--bord)}
.pol-content h2{font-size:.8rem;font-weight:800;text-transform:uppercase;letter-spacing:.08em;color:var(--acc);margin:1.8rem 0 .5rem}
.pol-content p,.pol-content li{font-size:.95rem;line-height:1.75;margin-bottom:.5rem}
.pol-content ul{padding-left:1.3rem;margin-bottom:.7rem}
.pol-content strong{color:var(--ink1)}
details{border-bottom:1px solid var(--bord);padding:.75rem 0}
summary{cursor:pointer;font-weight:700;color:var(--ink1);font-size:.98rem}
details p{margin:.55rem 0 0}
.pol-date{font-size:.85rem;color:var(--ink3);margin-bottom:1.2rem}
footer{text-align:center;padding:1.4rem;font-size:.8rem;color:var(--ink3);border-top:1px solid var(--bord)}
footer a{margin:0 .5rem;color:var(--ink3)}
</style></head><body>
<nav class="pol-nav"><a class="logo" href="/">GalaxyVy</a><span>${title.replace("&", "&amp;")}</span></nav>
${body}
<footer>© ${(/* @__PURE__ */ new Date()).getUTCFullYear()} GalaxyVy <a href="/privacy">Privacy Policy</a><a href="/terms">Terms of Service</a><a href="/help">Help</a><a href="/">Back to GalaxyVy</a></footer>
</body></html>`;
  return new Response(request.method === "HEAD" ? null : html, { headers: {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "public, max-age=300",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Content-Security-Policy": "default-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; frame-ancestors 'none'"
  } });
}
async function page(env, request) {
  const url = new URL(request.url);
  const asset = await env.ASSETS.fetch(new Request(new URL("/", url), request));
  if (!asset.ok || !(asset.headers.get("Content-Type") || "").includes("text/html")) return asset;
  let m;
  try {
    m = await metaFor(env, url);
  } catch (e) {
    console.error("seo meta", e?.stack || e);
    m = { ...HOME, image: base(env, url) + "/og-v3.png", url: base(env, url) + "/" };
  }
  const res = new HTMLRewriter().on("title", { element(el) {
    el.setInnerContent(m.title);
  } }).on("head", { element(el) {
    el.append(tags(m), { html: true });
  } }).transform(asset);
  const h = new Headers(res.headers);
  h.set("Cache-Control", "public, max-age=0, must-revalidate");
  h.set("Vary", "Accept-Encoding");
  return new Response(res.body, { status: res.status, headers: h });
}
function robots(env, request) {
  const b = base(env, new URL(request.url));
  return new Response(`User-agent: *
Allow: /
Disallow: /api/
Disallow: /webhooks/

Sitemap: ${b}/sitemap.xml
`, {
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=86400" }
  });
}
async function sitemap(env, request) {
  const b = base(env, new URL(request.url));
  const now = (/* @__PURE__ */ new Date()).toISOString();
  const [items, profiles] = await env.DB.batch([
    env.DB.prepare(
      `SELECT i.id, i.type, i.created_at FROM items i JOIN users u ON u.id = i.user_id
       WHERE i.type IN ('col','sub') AND i.fans_only = 0 AND i.is_private = 0 AND i.hidden = 0 AND i.deleted_at IS NULL AND (i.expires_at IS NULL OR i.expires_at > ?)
         AND u.suspended = 0 AND u.deleted_at IS NULL ORDER BY i.created_at DESC LIMIT 20000`
    ).bind(now),
    env.DB.prepare(
      `SELECT u.ref_code, u.username, MAX(i.created_at) AS updated FROM users u JOIN items i ON i.user_id = u.id
       WHERE i.type = 'col' AND i.deleted_at IS NULL AND u.suspended = 0 AND u.deleted_at IS NULL
       GROUP BY u.id ORDER BY updated DESC LIMIT 20000`
    )
  ]);
  const url = (loc, mod, pri) => `<url><loc>${esc(loc)}</loc>${mod ? `<lastmod>${esc(mod.slice(0, 10))}</lastmod>` : ""}<priority>${pri}</priority></url>`;
  const body = [
    url(b + "/", null, "1.0"),
    url(b + "/help", null, "0.5"),
    ...profiles.results.map((p) => url(profileUrl(b, p), p.updated, "0.7")),
    ...items.results.map((i) => url(`${b}/?pay=${i.type}:${i.id}`, i.created_at, "0.6"))
  ].join("\n");
  return new Response(`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${body}
</urlset>
`, {
    headers: { "Content-Type": "application/xml; charset=utf-8", "Cache-Control": "public, max-age=3600" }
  });
}

// src/alerts.js
// Once a day: delete photos and videos nobody uses any more, from storage and from the media list.
// Kept: anything on a live post, item or profile; anything on a post or item deleted less than 3 days ago
// (so a just-reported post can still be reviewed); and the photo of any item someone has bought (order history).
// Uploads never attached to anything are removed after 1 day.
async function mediaCleanup(env, force = false) {
  if (!env.MEDIA) return { deleted: 0 };
  const today = new Date().toISOString().slice(0, 10);
  if (!force) {
    const last = await env.DB.prepare("SELECT value FROM settings WHERE key = 'media_cleanup_day'").first();
    if (last?.value === today) return { deleted: 0 };
    await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('media_cleanup_day', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(today).run();
  }
  const dayAgo = new Date(Date.now() - 864e5).toISOString(), deletedBefore = new Date(Date.now() - 3 * 864e5).toISOString();
  const { results } = await env.DB.prepare(
    `SELECT m.key, m.bytes FROM media m
     WHERE m.created_at < ?1
       AND NOT EXISTS (SELECT 1 FROM items i WHERE i.image_key = m.key AND (i.deleted_at IS NULL OR i.deleted_at > ?2))
       AND NOT EXISTS (SELECT 1 FROM items i WHERE i.video = m.key AND (i.deleted_at IS NULL OR i.deleted_at > ?2))
       AND NOT EXISTS (SELECT 1 FROM users u WHERE u.avatar_key = m.key AND (u.deleted_at IS NULL OR u.deleted_at > ?2))
       AND NOT EXISTS (SELECT 1 FROM items i JOIN transactions t ON t.item_id = i.id WHERE i.image_key = m.key)
     LIMIT 500`
  ).bind(dayAgo, deletedBefore).all();
  if (!results.length) return { deleted: 0 };
  const keys = results.map((r) => r.key);
  await env.MEDIA.delete(keys);
  await env.DB.prepare("DELETE FROM media WHERE key IN (SELECT value FROM json_each(?))").bind(JSON.stringify(keys)).run();
  const bytes = results.reduce((a, r) => a + (r.bytes || 0), 0);
  console.log(`media cleanup: ${keys.length} files, ${Math.round(bytes / 1048576)} MB`);
  return { deleted: keys.length, bytes };
}
async function dailyDigest(env) {
  const now = /* @__PURE__ */ new Date();
  if (now.getUTCHours() !== parseInt(env.DIGEST_HOUR_UTC ?? "3", 10)) return;
  const today = now.toISOString().slice(0, 10);
  const last = await env.DB.prepare("SELECT value FROM settings WHERE key = 'digest_day'").first();
  if (last?.value === today) return;
  await env.DB.prepare("INSERT INTO settings (key, value) VALUES ('digest_day', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(today).run();
  const since = new Date(now.getTime() - 864e5).toISOString();
  const q = (sql, ...a) => env.DB.prepare(sql).bind(...a);
  const [pending, approved, failedHooks, mismatches, signups, volume, negative] = await env.DB.batch([
    q("SELECT currency, COUNT(*) AS n, SUM(amount_minor) AS total, MIN(created_at) AS oldest FROM withdrawals WHERE status = 'pending' GROUP BY currency"),
    q("SELECT COUNT(*) AS n FROM withdrawals WHERE status = 'approved'"),
    q("SELECT COUNT(*) AS n FROM webhook_deliveries WHERE status = 'failed' AND created_at >= ?", since),
    q("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'payment_amount_mismatch' AND created_at >= ?", since),
    q("SELECT COUNT(*) AS n FROM users WHERE created_at >= ?", since),
    q("SELECT currency, COUNT(*) AS n, SUM(gross_minor) AS gross, SUM(fee_minor) AS fees FROM transactions WHERE created_at >= ? GROUP BY currency", since),
    q(`SELECT COUNT(*) AS n FROM (SELECT user_id, currency, SUM(amt) AS b FROM (
         SELECT user_id, currency, amount_minor AS amt FROM ledger
         UNION ALL SELECT user_id, currency, -amount_minor FROM withdrawals WHERE status != 'rejected'
       ) GROUP BY user_id, currency HAVING b < 0)`)
  ]);
  const lines = [];
  const vol = volume.results.map((v) => `${money(v.gross, v.currency)} (${v.n} payments, fees ${money(v.fees, v.currency)})`);
  lines.push(`Last 24h: ${vol.length ? vol.join(", ") : "no payments"} \xB7 ${signups.results[0].n} new signups`);
  for (const p of pending.results) {
    const days = Math.floor((now - new Date(p.oldest)) / 864e5);
    lines.push(`Pending withdrawals: ${p.n} \xD7 ${p.currency} = ${money(p.total, p.currency)} (oldest ${days} day${days === 1 ? "" : "s"})`);
  }
  if (approved.results[0].n) lines.push(`Approved, not yet paid: ${approved.results[0].n}`);
  if (failedHooks.results[0].n) lines.push(`\u26A0\uFE0F Merchant webhooks that failed after all retries: ${failedHooks.results[0].n}`);
  if (mismatches.results[0].n) lines.push(`\u26A0\uFE0F Payment amount mismatches: ${mismatches.results[0].n}`);
  if (negative.results[0].n) lines.push(`\u26A0\uFE0F Merchants with a negative balance: ${negative.results[0].n}`);
  await alert(env, `Daily summary ${today}`, lines);
}

// src/index.js
function checkCsrf(request, env) {
  const origin = request.headers.get("Origin");
  const self = new URL(request.url).origin;
  const allowed = [self, env.APP_URL && env.APP_URL.replace(/\/$/, "")].filter(Boolean);
  if (origin && !allowed.includes(origin)) throw new HttpError(403, "Cross-site request blocked", "csrf");
  if (!["GalaxyVy", "VyCheckout"].includes(request.headers.get("X-Requested-With"))) throw new HttpError(403, "Missing request header", "csrf");
}
async function stripeWebhook(env, request, ctx) {
  const raw = await request.text();
  if (!await verifyStripeSignature(env, request.headers.get("Stripe-Signature"), raw)) {
    console.warn("Stripe webhook signature rejected");
    return new Response("invalid signature", { status: 400 });
  }
  const event = JSON.parse(raw);
  await stripeKycEvent(env, event) || await stripeOneTimeEvent(env, ctx, event) || await stripeSubscriptionEvent(env, ctx, event);
  return new Response("ok");
}
async function route(request, env, ctx) {
  const url = new URL(request.url);
  const p = url.pathname;
  const m = request.method;
  if (m === "POST" && p === "/webhooks/stripe") return stripeWebhook(env, request, ctx);
  if (p.startsWith("/api/v1/")) return apiV1(env, request, p);
  if (m === "GET" && p === "/api/auth/google/start") return googleStart(env, request);
  if (m === "GET" && p === "/api/auth/google/callback") return googleCallback(env, request, ctx);
  if (m === "GET" && p === "/api/auth/verify") return verifyEmail(env, request);
  if ((m === "GET" || m === "HEAD") && p.startsWith("/api/media/")) return serve(env, request, p.slice("/api/media/".length));
  if ((m === "GET" || m === "HEAD") && /^\/api\/posts\/[A-Za-z0-9-]{1,64}\/photo$/.test(p)) return postPhoto(env, request, p.split("/")[3]);
  if ((m === "GET" || m === "HEAD") && /^\/api\/posts\/[A-Za-z0-9-]{1,64}\/video$/.test(p)) return postVideo(env, request, p.split("/")[3]);
  if ((m === "GET" || m === "HEAD") && p.startsWith("/api/posts/preview/")) return previewPhoto(env, request, p.slice("/api/posts/preview/".length));
  if ((m === "GET" || m === "HEAD") && p.startsWith("/api/download/")) return download(env, request, p.slice("/api/download/".length));
  if (m !== "GET" && m !== "HEAD") checkCsrf(request, env);
  if (m === "POST" && /^\/api\/dropship\/orders\/[A-Za-z0-9-]{1,64}\/retry$/.test(p)) return dropshipRetry(env, request, p.split("/")[4], ctx);
  switch (`${m} ${p}`) {
    case "GET /api/config":
      return publicConfig(env);
    case "POST /api/human":
      return verifyHuman(env, request);
    case "GET /api/stats/sales":
      return salesStats(env, request);
    case "GET /api/me/orders":
      return myOrders(env, request);
    case "POST /api/dropship/lookup":
      return dropshipLookup(env, request);
    case "POST /api/dropship/quote":
      return dropshipQuote(env, request);
    case "POST /api/dropship/items":
      return dropshipCreate(env, request);
    case "GET /api/dropship":
      return dropshipOrders(env, request);
    case "GET /api/me/instant-payout":
      return instantPayoutInfo(env, request);
    case "POST /api/me/instant-payout":
      return instantPayout(env, request);
    case "POST /api/dropship/connect":
      return dropshipConnect(env, request);
    case "DELETE /api/dropship/connect":
      return dropshipDisconnect(env, request);
    case "PATCH /api/dropship/settings":
      return dropshipSettings(env, request);
    case "GET /api/me":
      return me(env, request);
    case "PATCH /api/me":
      return updateProfile(env, request);
    case "GET /api/dashboard":
      return dashboard(env, request);
    case "GET /api/feed":
      return feed(env, request);
    case "GET /api/explore":
      return explore(env, request);
    case "GET /api/suggested":
      return suggested(env, request);
    case "POST /api/media":
      return upload(env, request);
    case "POST /api/files":
      return uploadFile(env, request);
    case "GET /api/username":
      return usernameAvailable(env, request);
    case "GET /api/connect":
      return connectStatus(env, request);
    case "POST /api/connect/manual":
      return connectManual(env, request, ctx);
    case "GET /api/admin/sellers":
      return listSellerRequests(env, request);
    case "POST /api/connect/start":
      return connectStart(env, request);
    case "POST /api/connect/dashboard":
      return connectDashboard(env, request);
    case "PATCH /api/connect":
      return connectSettings(env, request);
    case "GET /api/kyc":
      return kycStatus(env, request);
    case "POST /api/kyc/start":
      return kycStart(env, request);
    case "GET /api/codes":
      return listCodes(env, request);
    case "POST /api/codes":
      return createCode(env, request);
    case "POST /api/public/discount":
      return checkCode(env, request);
    case "POST /api/auth/signup":
      return signup(env, request, ctx);
    case "POST /api/auth/login":
      return login(env, request);
    case "POST /api/auth/logout":
      return logout(env, request);
    case "POST /api/auth/forgot":
      return forgot(env, request, ctx);
    case "POST /api/auth/reset":
      return resetPassword(env, request);
    case "POST /api/auth/resend-verification":
      return resendVerification(env, request, ctx);
    case "POST /api/account/password":
      return changePassword(env, request);
    case "POST /api/account/email":
      return changeEmail(env, request, ctx);
    case "PATCH /api/account/settings":
      return updateSettings(env, request);
    case "POST /api/account/logout-all":
      return logoutAll(env, request);
    case "DELETE /api/account":
      return deleteAccount(env, request, ctx);
    case "POST /api/items":
      return createItem(env, request);
    case "POST /api/withdrawals":
      return requestWithdrawal(env, request, ctx);
    case "POST /api/api-key":
      return createApiKey(env, request);
    case "DELETE /api/api-key":
      return revokeApiKey(env, request);
    case "PUT /api/webhook":
      return setWebhook(env, request);
    case "POST /api/pay/stripe/intent":
      return stripeCreateIntent(env, request);
    case "POST /api/pay/stripe/confirm":
      return stripeConfirm(env, request, ctx);
    case "POST /api/pay/stripe/subscribe":
      return stripeSubscribe(env, request);
    case "POST /api/pay/stripe/subscribe/confirm":
      return stripeSubscribeConfirm(env, request, ctx);
    case "POST /api/public/subscriptions/lookup":
      return publicLookup(env, request);
    case "POST /api/public/subscriptions/cancel":
      return publicCancel(env, request);
    case "GET /api/admin/withdrawals":
      return listWithdrawals(env, request);
    case "GET /api/admin/users":
      return listUsers(env, request);
    case "GET /api/admin/transactions":
      return listTransactions(env, request);
    case "GET /api/admin/stats":
      return stats(env, request);
    case "POST /api/reports":
      return createReport(env, request, ctx);
    case "GET /api/admin/reports":
      return listReports(env, request);
  }
  const seg = p.split("/").filter(Boolean);
  const [, res, rid] = seg;
  if (seg[0] === "api" && rid) {
    if (res === "items" && m === "DELETE" && seg.length === 3) return deleteItem(env, request, rid);
    if (res === "items" && m === "PATCH" && seg[3] === "stock") return setStock(env, request, rid);
    if (res === "subscriptions" && m === "POST" && seg[3] === "cancel") return merchantCancel(env, request, rid);
    if (res === "transactions" && m === "POST" && seg[3] === "ship") return markShipped(env, request, rid, ctx);
    if (res === "codes" && seg.length === 3 && m === "PATCH") return updateCode(env, request, rid);
    if (res === "codes" && seg.length === 3 && m === "DELETE") return deleteCode(env, request, rid);
    if (res === "items" && seg[3] === "like" && (m === "POST" || m === "DELETE")) return like(env, request, rid, m === "POST");
    if (res === "items" && seg[3] === "comments" && m === "GET") return listComments(env, request, rid);
    if (res === "items" && seg[3] === "comments" && m === "POST") return addComment(env, request, rid);
    if (res === "comments" && seg.length === 3 && m === "DELETE") return deleteComment(env, request, rid);
    if (res === "follows" && seg.length === 3 && (m === "POST" || m === "DELETE")) return follow(env, request, rid, m === "POST");
    if (res === "public" && m === "GET" && rid === "items" && seg[3]) return publicItem(env, request, seg[3]);
    if (res === "public" && m === "GET" && rid === "profiles" && seg[3]) return publicProfile(env, request, seg[3]);
    if (res === "admin" && rid === "withdrawals" && seg[3] && m === "POST") {
      if (!seg[4]) return updateWithdrawal(env, request, seg[3], ctx);
    }
    if (res === "admin" && rid === "sellers" && seg[3] && m === "POST") return decideSellerRequest(env, request, seg[3], ctx);
    if (res === "admin" && rid === "reports" && seg[3] && seg[4] && m === "POST") return resolveReport(env, request, seg[3], seg[4]);
    if (res === "admin" && rid === "users" && seg[3]) {
      if (m === "POST" && seg[4] === "suspend") return setSuspended(env, request, seg[3]);
      if (m === "POST" && seg[4] === "adjust") return adjustBalance(env, request, seg[3]);
      if (m === "POST" && seg[4] === "hold") return setHold(env, request, seg[3]);
      if (m === "POST" && seg[4] === "kyc") return adminSetKyc(env, request, seg[3]);
      if (m === "DELETE" && !seg[4]) return deleteUser(env, request, seg[3]);
    }
  }
  return json({ error: "Not found" }, 404);
}
// Security headers on every response, added here so they hold whether or not the static _headers file is applied.
// Responses that set their own stricter policy (downloads, policy pages, media) keep it.
var SITE_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline' https://js.stripe.com https://pay.google.com https://cdnjs.cloudflare.com https://challenges.cloudflare.com https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: blob: https:; media-src 'self' blob:; connect-src 'self' https://challenges.cloudflare.com https://api.stripe.com https://*.stripe.com https://pay.google.com https://cloudflareinsights.com; frame-src https://challenges.cloudflare.com https://js.stripe.com https://hooks.stripe.com https://*.stripe.com https://pay.google.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'";
var SECURITY_HEADERS = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(self \"https://js.stripe.com\")"
};
function withSecurityHeaders(res) {
  if (!res || res.status === 101) return res;
  const h = new Headers(res.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) if (!h.has(k)) h.set(k, v);
  if (!h.has("Content-Security-Policy") && (h.get("Content-Type") || "").includes("text/html")) h.set("Content-Security-Policy", SITE_CSP);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}
var index_default = {
  async fetch(request, env, ctx) {
    return withSecurityHeaders(await handleRequest(request, env, ctx));
  },
  // Every 5 minutes: retry merchant webhooks, automatic payouts, daily admin summary, tidy up
  async scheduled(event, env, ctx) {
    return _sched.run(event, env, ctx);
  }
};
async function handleRequest(request, env, ctx) {
  {
    const u0 = new URL(request.url);
    const p = u0.pathname;
    // Old addresses (vycheckout.com, www.) move to the main one; API calls and payment webhooks keep working where they are
    if (env.CANONICAL_HOST && u0.hostname !== env.CANONICAL_HOST && u0.hostname !== "localhost" && u0.hostname !== "127.0.0.1"
        && (request.method === "GET" || request.method === "HEAD") && !p.startsWith("/api/") && !p.startsWith("/webhooks/")) {
      return Response.redirect(`https://${env.CANONICAL_HOST}${p}${u0.search}`, 301);
    }
    // GalaxyVy Pay test-mode sandbox: its own code and database, no Stripe
    if (p === "/sandbox" || p.startsWith("/sandbox/")) return handleSandbox(request, env);
    if (request.method === "GET" || request.method === "HEAD") {
      try {
        if (p === "/offline") return env.ASSETS.fetch(request);
        if (p === "/developers" || p === "/developers/") return env.ASSETS.fetch(new Request(new URL("/developers", u0), request));
        { const pm = POLICY_PATH.exec(p); if (pm) return await policyPage(env, request, pm[1].toLowerCase()); }
        if (p === "/" || p === "/index.html" || PAGE_PATH.test(p)) return await page(env, request);
        if (p === "/robots.txt") return robots(env, request);
        if (p === "/sitemap.xml") return await sitemap(env, request);
      } catch (e) {
        console.error("seo", e?.stack || e);
      }
    }
    if (!p.startsWith("/api/") && !p.startsWith("/webhooks/")) return env.ASSETS.fetch(request);
    try {
      return await route(request, env, ctx);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message, code: e.code }, e.status);
      console.error("Unhandled error", p, e?.stack || e);
      return json({ error: "Something went wrong. Please try again." }, 500);
    }
  }
}
var _sched = {
  async run(event, env, ctx) {
    const job = async (name, fn) => {
      try {
        await fn();
      } catch (e) {
        console.error(`cron ${name}`, e?.stack || e);
      }
    };
    ctx.waitUntil((async () => {
      await job("webhooks", () => retryDueWebhooks(env));
      await job("auto-payouts", () => autoPayouts(env, ctx));
      await job("digest", () => dailyDigest(env));
      await job("media-cleanup", () => mediaCleanup(env));
      await job("dropship", () => dropshipRun(env));
      await job("dropship-daily", () => dropshipDaily(env));
      await job("subscriptions", () => cleanupPending(env));
      await job("cleanup", async () => {
        const now = Date.now();
        await env.DB.batch([
          env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now),
          env.DB.prepare("DELETE FROM auth_tokens WHERE expires_at < ?").bind(now - 864e5),
          env.DB.prepare("DELETE FROM rate_limits WHERE window_start < ?").bind(now - 864e5),
          env.DB.prepare("DELETE FROM orders WHERE status = 'created' AND created_at < ?").bind(new Date(now - 30 * 864e5).toISOString()),
          env.DB.prepare("DELETE FROM email_log WHERE at < ?").bind(new Date(now - 30 * 864e5).toISOString())
        ]);
      });
    })());
  }
};
export {
  index_default as default
};
