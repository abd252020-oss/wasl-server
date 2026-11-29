// خادم وصل: بدون أي مكتبات خارجية، يعمل بـ Node.js 18 أو أحدث
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, "data.json");
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "*";
const MAX_BODY = 100 * 1024;

let db = { users: [], messages: [], sessions: {} };
const streams = new Map(); // userId -> Set of response objects (SSE)

function load() {
  if (fs.existsSync(DATA_FILE)) db = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
}
function save() {
  const tmp = DATA_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DATA_FILE);
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return { salt, hash };
}
function checkPassword(password, user) {
  const { hash } = hashPassword(password, user.salt);
  return crypto.timingSafeEqual(Buffer.from(hash, "hex"), Buffer.from(user.hash, "hex"));
}

function normalizePhone(raw) {
  const cleaned = String(raw || "").replace(/[\s\-()]/g, "");
  return /^\+?\d{7,15}$/.test(cleaned) ? cleaned : null;
}

function publicUser(u) {
  return { id: u.id, name: u.name, phone: u.phone, about: u.about || "" };
}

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
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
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
  return uid ? db.users.find((u) => u.id === uid) : null;
}

function newSession(userId) {
  const token = crypto.randomBytes(32).toString("hex");
  db.sessions[token] = userId;
  save();
  return token;
}

function pushEvent(userIds, event, data) {
  for (const uid of userIds) {
    const set = streams.get(uid);
    if (!set) continue;
    for (const res of set) res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  }
}

async function handle(req, res) {
  const url = new URL(req.url, "http://localhost");
  const p = url.pathname;

  if (req.method === "OPTIONS") return send(res, 204, {});

  // إنشاء حساب
  if (req.method === "POST" && p === "/api/register") {
    const b = await readBody(req);
    const name = String(b.name || "").trim();
    const phone = normalizePhone(b.phone);
    const password = String(b.password || "");
    if (!name || name.length > 40) return send(res, 400, { error: "الاسم مطلوب (حتى 40 حرفاً)" });
    if (!phone) return send(res, 400, { error: "رقم الهاتف غير صحيح" });
    if (password.length < 6) return send(res, 400, { error: "كلمة المرور قصيرة (6 أحرف على الأقل)" });
    if (db.users.some((u) => u.phone === phone)) return send(res, 409, { error: "هذا الرقم مسجل بالفعل" });

    const { salt, hash } = hashPassword(password);
    const user = { id: crypto.randomUUID(), name, phone, about: "", salt, hash, createdAt: Date.now() };
    db.users.push(user);
    const token = newSession(user.id);
    save();
    return send(res, 201, { token, user: publicUser(user) });
  }

  // تسجيل الدخول
  if (req.method === "POST" && p === "/api/login") {
    const b = await readBody(req);
    const phone = normalizePhone(b.phone);
    const user = phone && db.users.find((u) => u.phone === phone);
    if (!user || !checkPassword(String(b.password || ""), user)) {
      return send(res, 401, { error: "رقم الهاتف أو كلمة المرور غير صحيحة" });
    }
    return send(res, 200, { token: newSession(user.id), user: publicUser(user) });
  }

  // تسجيل الخروج
  if (req.method === "POST" && p === "/api/logout") {
    const h = req.headers.authorization || "";
    if (h.startsWith("Bearer ")) { delete db.sessions[h.slice(7)]; save(); }
    return send(res, 200, { ok: true });
  }

  const me = currentUser(req, url);
  if (!me) return send(res, 401, { error: "يجب تسجيل الدخول" });

  // بيانات المستخدم الحالي
  if (req.method === "GET" && p === "/api/me") {
    return send(res, 200, { user: publicUser(me) });
  }

  // تحديث الاسم والحالة
  if (req.method === "POST" && p === "/api/me") {
    const b = await readBody(req);
    if (typeof b.name === "string" && b.name.trim()) me.name = b.name.trim().slice(0, 40);
    if (typeof b.about === "string") me.about = b.about.slice(0, 139);
    save();
    return send(res, 200, { user: publicUser(me) });
  }

  // قائمة المستخدمين الآخرين
  if (req.method === "GET" && p === "/api/users") {
    return send(res, 200, { users: db.users.filter((u) => u.id !== me.id).map(publicUser) });
  }

  // رسائل المحادثة مع مستخدم معين
  if (req.method === "GET" && p === "/api/messages") {
    const withId = url.searchParams.get("with");
    const list = db.messages
      .filter((m) => (m.from === me.id && m.to === withId) || (m.from === withId && m.to === me.id))
      .slice(-200);
    return send(res, 200, { messages: list });
  }

  // إرسال رسالة
  if (req.method === "POST" && p === "/api/messages") {
    const b = await readBody(req);
    const text = String(b.text || "").trim();
    const recipient = db.users.find((u) => u.id === b.to);
    if (!recipient) return send(res, 404, { error: "المستخدم غير موجود" });
    if (!text || text.length > 2000) return send(res, 400, { error: "نص الرسالة غير صالح" });

    const msg = {
      id: crypto.randomUUID(), from: me.id, to: recipient.id,
      text, createdAt: Date.now(), readAt: null
    };
    db.messages.push(msg);
    save();
    pushEvent([me.id, recipient.id], "message", msg);
    return send(res, 201, { message: msg });
  }

  // تحديث حالة القراءة
  if (req.method === "POST" && p === "/api/read") {
    const b = await readBody(req);
    const now = Date.now();
    let changed = 0;
    for (const m of db.messages) {
      if (m.from === b.with && m.to === me.id && !m.readAt) { m.readAt = now; changed++; }
    }
    if (changed) { save(); pushEvent([b.with], "read", { by: me.id, at: now }); }
    return send(res, 200, { updated: changed });
  }

  // الأحداث الفورية (SSE)
  if (req.method === "GET" && p === "/api/events") {
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      "Connection": "keep-alive",
      "Access-Control-Allow-Origin": ALLOWED_ORIGIN
    });
    res.write(": connected\n\n");
    if (!streams.has(me.id)) streams.set(me.id, new Set());
    streams.get(me.id).add(res);
    const heartbeat = setInterval(() => res.write(": ping\n\n"), 25000);
    req.on("close", () => {
      clearInterval(heartbeat);
      const set = streams.get(me.id);
      if (set) { set.delete(res); if (!set.size) streams.delete(me.id); }
    });
    return;
  }

  return send(res, 404, { error: "غير موجود" });
}

load();
http.createServer((req, res) => {
  handle(req, res).catch((err) => {
    if (err.message === "TOO_LARGE") return send(res, 413, { error: "الطلب كبير جداً" });
    if (err.message === "BAD_JSON") return send(res, 400, { error: "بيانات غير صالحة" });
    console.error(err);
    if (!res.headersSent) send(res, 500, { error: "خطأ في الخادم" });
  });
}).listen(PORT, () => console.log(`وصل يعمل على المنفذ ${PORT}`));
