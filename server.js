// خادم وصل: التحقق بالبريد الإلكتروني عبر رمز مؤقت، ثم تسجيل الحساب
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

let nodemailer = null;
try { nodemailer = require("nodemailer"); } catch (e) { /* يُثبَّت عبر npm install */ }

const PORT = process.env.PORT || 3000;
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, "data.json");
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "*";
const MAX_BODY = 100 * 1024;
const CODE_TTL = 10 * 60 * 1000; // 10 دقائق
console.log(`[إعداد] nodemailer: ${nodemailer ? "موجود" : "غير مثبّت (شغّل npm install)"} | SMTP_USER: ${process.env.SMTP_USER ? "موجود" : "مفقود"} | SMTP_PASS: ${process.env.SMTP_PASS ? "موجود" : "مفقود"} | DEV_MODE: ${process.env.DEV_MODE || "0"}`);

let db = { users: [], messages: [], sessions: {} };
const streams = new Map();   // userId -> Set of SSE responses
const pending = new Map();   // رقم الهاتف -> بيانات التحقق المؤقتة

function load() { if (fs.existsSync(DATA_FILE)) db = JSON.parse(fs.readFileSync(DATA_FILE, "utf8")); }
function save() { const tmp = DATA_FILE + ".tmp"; fs.writeFileSync(tmp, JSON.stringify(db)); fs.renameSync(tmp, DATA_FILE); }

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  return { salt, hash: crypto.scryptSync(password, salt, 64).toString("hex") };
}
function checkPassword(password, user) {
  if (!user || !user.salt) return false;
  const { hash } = hashPassword(password, user.salt);
  return crypto.timingSafeEqual(Buffer.from(hash, "hex"), Buffer.from(user.hash, "hex"));
}

// الرقم لازم يكون بصيغة دولية: يبدأ بـ + ثم 8 إلى 15 رقماً
function normPhone(raw) {
  const c = String(raw || "").replace(/[\s\-()]/g, "");
  return /^\+\d{8,15}$/.test(c) ? c : null;
}
function validEmail(e) { return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e); }
// المستخدم يكتب إما بريداً أو رقماً فقط
function normId(raw) {
  const s = String(raw || "").trim();
  if (s.includes("@")) return validEmail(s.toLowerCase()) ? { kind: "email", key: s.toLowerCase() } : null;
  const p = normPhone(s);
  return p ? { kind: "phone", key: p } : null;
}
function maskEmail(e) { const [a, b] = e.split("@"); return a.slice(0, 2) + "***@" + b; }

async function sendSms(to, code) {
  const sid = process.env.TWILIO_SID, token = process.env.TWILIO_TOKEN, from = process.env.TWILIO_FROM;
  if (!sid || !token || !from) throw new Error("التحقق بالرقم غير مفعّل بعد، استخدم البريد الإلكتروني");
  const body = new URLSearchParams({ To: to, From: from, Body: `رمز التحقق لوصل: ${code}` });
  const r = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`, {
    method: "POST",
    headers: { "Authorization": "Basic " + Buffer.from(sid + ":" + token).toString("base64"), "Content-Type": "application/x-www-form-urlencoded" },
    body
  });
  if (!r.ok) throw new Error("تعذر إرسال الرسالة إلى هذا الرقم");
}
async function sendCode(channel, to, code) {
  if (process.env.DEV_MODE === "1") { console.log("[DEV] رمز التحقق لـ", to, "هو", code); return; }
  if (channel === "phone") return sendSms(to, code);
  if (!nodemailer || !process.env.SMTP_USER || !process.env.SMTP_PASS) {
    throw new Error("خدمة إرسال البريد غير مفعّلة على الخادم");
  }
  const t = nodemailer.createTransport({ service: "gmail", auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } });
  try {
    await t.sendMail({
      from: `"وصل" <${process.env.SMTP_USER}>`,
      to,
      subject: "رمز التحقق - وصل",
      text: `رمز التحقق الخاص بك هو: ${code}\nصالح لمدة 10 دقائق. لا تشاركه مع أحد.`
    });
  } catch (err) {
    console.error("[فشل إرسال البريد]", err.code || "", err.message);
    if (err.code === "EAUTH") throw new Error("فشل الدخول إلى حساب Gmail على الخادم، تحقق من SMTP_USER وكلمة مرور التطبيق");
    throw new Error("تعذر إرسال البريد الإلكتروني، حاول مرة أخرى لاحقاً");
  }
}

function publicUser(u) { return { id: u.id, name: u.name, phone: u.phone, about: u.about || "" }; }

function send(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
  });
  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on("data", c => {
      size += c.length;
      if (size > MAX_BODY) { reject(new Error("TOO_LARGE")); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {}); }
      catch { reject(new Error("BAD_JSON")); }
    });
    req.on("error", reject);
  });
}

function currentUser(req, url) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : url.searchParams.get("token");
  const uid = token && db.sessions[token];
  return uid ? db.users.find(u => u.id === uid) : null;
}
function newSession(userId) {
  const token = crypto.randomBytes(32).toString("hex");
  db.sessions[token] = userId; save();
  return token;
}
function pushEvent(userIds, event, data) {
  for (const uid of userIds) {
    const set = streams.get(uid);
    if (!set) continue;
    for (const r of set) r.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  }
}

async function handle(req, res) {
  const url = new URL(req.url, "http://localhost");
  const p = url.pathname;
  if (req.method === "OPTIONS") return send(res, 204, {});
  if (req.method === "GET" && p === "/api/health") {
    return send(res, 200, { ok: true, mail: Boolean(nodemailer && process.env.SMTP_USER && process.env.SMTP_PASS), devMode: process.env.DEV_MODE === "1" });
  }

  // الخطوة 1: إرسال الرمز إلى البريد أو الرقم الذي كتبه المستخدم
  if (req.method === "POST" && p === "/api/auth/start") {
    const b = await readBody(req);
    const mode = b.mode === "register" ? "register" : "login";
    const id = normId(b.identifier);
    if (!id) return send(res, 400, { error: "اكتب رقماً مع رمز الدولة مثل +961 أو بريداً إلكترونياً" });
    const password = String(b.password || "");
    const isPhone = id.kind === "phone";
    let target, extra = {};
    if (mode === "register") {
      const name = String(b.name || "").trim();
      if (!name || name.length > 40) return send(res, 400, { error: "اكتب الاسم" });
      if (password.length < 6) return send(res, 400, { error: "كلمة المرور 6 أحرف على الأقل" });
      if (db.users.some(u => (isPhone ? u.phone : u.email) === id.key)) {
        return send(res, 409, { error: isPhone ? "الرقم مسجل مسبقاً. سجّل الدخول" : "البريد الإلكتروني مسجل مسبقاً" });
      }
      target = id.key;
      extra = { name, pw: hashPassword(password), kind: id.kind };
    } else {
      const u = db.users.find(x => (isPhone ? x.phone : x.email) === id.key);
      if (!u || !checkPassword(password, u)) return send(res, 401, { error: "البيانات غير صحيحة" });
      target = id.key;
      extra = { kind: id.kind };
    }
    const code = String(crypto.randomInt(100000, 1000000));
    pending.set(id.key, { mode, code, exp: Date.now() + CODE_TTL, tries: 0, ...extra });
    try { await sendCode(id.kind, target, code); }
    catch (e) { pending.delete(id.key); return send(res, 500, { error: e.message }); }
    const sentTo = id.kind === "email" ? maskEmail(target) : "•••" + target.slice(-4);
    return send(res, 200, { ok: true, sentTo });
  }

  // الخطوة 2: التحقق من الرمز وإكمال التسجيل أو الدخول
  if (req.method === "POST" && p === "/api/auth/verify") {
    const b = await readBody(req);
    const id = normId(b.identifier);
    const P = id && pending.get(id.key);
    if (!P) return send(res, 400, { error: "انتهت صلاحية الرمز، أعد الإرسال" });
    if (Date.now() > P.exp) { pending.delete(id.key); return send(res, 400, { error: "انتهت صلاحية الرمز، أعد الإرسال" }); }
    if (String(b.code || "").trim() !== P.code) {
      P.tries++;
      if (P.tries >= 5) { pending.delete(id.key); return send(res, 400, { error: "تجاوزت عدد المحاولات، أعد الإرسال" }); }
      return send(res, 400, { error: "الرمز غير صحيح" });
    }
    pending.delete(id.key);
    let user;
    if (P.mode === "register") {
      if (db.users.some(u => u.phone === id.key || u.email === id.key)) return send(res, 409, { error: "الحساب موجود مسبقاً" });
      user = { id: crypto.randomUUID(), name: P.name, phone: P.kind === "phone" ? id.key : "", email: P.kind === "email" ? id.key : "",
               about: "", salt: P.pw.salt, hash: P.pw.hash, createdAt: Date.now() };
      db.users.push(user); save();
    } else {
      user = db.users.find(u => (id.kind === "phone" ? u.phone : u.email) === id.key);
      if (!user) return send(res, 404, { error: "الحساب غير موجود" });
    }
    const token = newSession(user.id);
    return send(res, 200, { token, user: publicUser(user) });
  }

  if (req.method === "POST" && p === "/api/logout") {
    const h = req.headers.authorization || "";
    if (h.startsWith("Bearer ")) { delete db.sessions[h.slice(7)]; save(); }
    return send(res, 200, { ok: true });
  }

  const me = currentUser(req, url);
  if (!me) return send(res, 401, { error: "يجب تسجيل الدخول" });

  if (req.method === "GET" && p === "/api/me") return send(res, 200, { user: { ...publicUser(me), email: me.email || "" } });

  if (req.method === "POST" && p === "/api/me") {
    const b = await readBody(req);
    if (typeof b.name === "string" && b.name.trim()) me.name = b.name.trim().slice(0, 40);
    if (typeof b.about === "string") me.about = b.about.slice(0, 139);
    save();
    return send(res, 200, { user: publicUser(me) });
  }

  if (req.method === "GET" && p === "/api/users") {
    return send(res, 200, { users: db.users.filter(u => u.id !== me.id).map(publicUser) });
  }

  if (req.method === "GET" && p === "/api/messages") {
    const withId = url.searchParams.get("with");
    const list = db.messages
      .filter(m => (m.from === me.id && m.to === withId) || (m.from === withId && m.to === me.id))
      .slice(-200);
    return send(res, 200, { messages: list });
  }

  if (req.method === "POST" && p === "/api/messages") {
    const b = await readBody(req);
    const text = String(b.text || "").trim();
    const recipient = db.users.find(u => u.id === b.to);
    if (!recipient) return send(res, 404, { error: "المستخدم غير موجود" });
    if (!text || text.length > 2000) return send(res, 400, { error: "نص الرسالة غير صالح" });
    const msg = { id: crypto.randomUUID(), from: me.id, to: recipient.id, text, createdAt: Date.now(), readAt: null };
    db.messages.push(msg); save();
    pushEvent([me.id, recipient.id], "message", msg);
    return send(res, 201, { message: msg });
  }

  if (req.method === "POST" && p === "/api/read") {
    const b = await readBody(req);
    const now = Date.now(); let changed = 0;
    for (const m of db.messages) {
      if (m.from === b.with && m.to === me.id && !m.readAt) { m.readAt = now; changed++; }
    }
    if (changed) { save(); pushEvent([b.with], "read", { by: me.id, at: now }); }
    return send(res, 200, { updated: changed });
  }

  if (req.method === "GET" && p === "/api/events") {
    res.writeHead(200, {
      "Content-Type": "text/event-stream", "Cache-Control": "no-cache", "Connection": "keep-alive",
      "Access-Control-Allow-Origin": ALLOWED_ORIGIN
    });
    res.write(": connected\n\n");
    if (!streams.has(me.id)) streams.set(me.id, new Set());
    streams.get(me.id).add(res);
    const hb = setInterval(() => res.write(": ping\n\n"), 25000);
    req.on("close", () => {
      clearInterval(hb);
      const set = streams.get(me.id);
      if (set) { set.delete(res); if (!set.size) streams.delete(me.id); }
    });
    return;
  }

  return send(res, 404, { error: "غير موجود" });
}

load();
http.createServer((req, res) => {
  handle(req, res).catch(err => {
    if (err.message === "TOO_LARGE") return send(res, 413, { error: "الطلب كبير جداً" });
    if (err.message === "BAD_JSON") return send(res, 400, { error: "بيانات غير صالحة" });
    console.error(err);
    if (!res.headersSent) send(res, 500, { error: "خطأ في الخادم" });
  });
}).listen(PORT, () => console.log(`وصل يعمل على المنفذ ${PORT}`));
