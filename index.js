const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

const BREVO_API_KEY = process.env.BREVO_API_KEY || "";
const SENDER_EMAIL = process.env.SENDER_EMAIL || "shubhampathade4693@gmail.com";
const SENDER_NAME = process.env.SENDER_NAME || "Library Management System";
const OTP_TTL_MS = 10 * 60 * 1000;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const FINE_PER_DAY = 5;

const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || "shubhampathade4693@gmail.com")
  .split(",")
  .map((e) => e.trim().toLowerCase())
  .filter(Boolean);

const DATA_DIR = path.join(__dirname, "data");
const DATA_FILE = path.join(DATA_DIR, "library.json");

function loadStore() {
  const fallback = {
    members: [],
    books: [],
    tx: [],
    n: { B: 0, U: 0, I: 0 }
  };
  try {
    if (!fs.existsSync(DATA_FILE)) return fallback;
    const raw = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
    return {
      members: Array.isArray(raw.members) ? raw.members : [],
      books: Array.isArray(raw.books) ? raw.books : [],
      tx: Array.isArray(raw.tx) ? raw.tx : [],
      n: {
        B: Number(raw.n?.B) || 0,
        U: Number(raw.n?.U) || 0,
        I: Number(raw.n?.I) || 0
      }
    };
  } catch (_) {
    return fallback;
  }
}

function saveStore(storeObj) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(DATA_FILE, JSON.stringify(storeObj, null, 2), "utf8");
}

const store = loadStore();
const otpStore = new Map();
const sessionStore = new Map();

app.use(express.json());
app.use(express.static(__dirname));

function isAdminEmail(email) {
  return ADMIN_EMAILS.includes(String(email || "").trim().toLowerCase());
}

function normalizePhone(phone) {
  return String(phone || "").replace(/\D/g, "").slice(-10);
}

function findMemberByEmail(email) {
  const target = String(email || "").trim().toLowerCase();
  return store.members.find((m) => String(m.email || "").trim().toLowerCase() === target);
}

function findMemberByPhone(phone, excludeEmail = "") {
  const targetPhone = normalizePhone(phone);
  const exclude = String(excludeEmail || "").trim().toLowerCase();
  if (!targetPhone) return null;
  return store.members.find(
    (m) =>
      normalizePhone(m.phone) === targetPhone &&
      String(m.email || "").trim().toLowerCase() !== exclude
  );
}

function isValidPhone(phone) {
  return /^[6-9][0-9]{9}$/.test(normalizePhone(phone));
}

function isValidOtp(otp) {
  return /^[0-9]{6}$/.test(String(otp || "").trim());
}

function calcFine(t) {
  if (t.returned && typeof t.fine === "number") return t.fine;
  if (!t.dueDate) return 0;
  const due = new Date(`${t.dueDate}T00:00:00`);
  if (Number.isNaN(due.getTime())) return 0;
  const now = new Date();
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const days = Math.floor((today - due) / 86400000);
  return days > 0 ? days * FINE_PER_DAY : 0;
}

function getBearerToken(req) {
  const auth = req.headers.authorization || "";
  if (!auth.startsWith("Bearer ")) return "";
  return auth.slice(7).trim();
}

function requireAuth(req, res, next) {
  const token = getBearerToken(req);
  const session = sessionStore.get(token);
  if (!session || session.expiresAt < Date.now()) {
    if (token) sessionStore.delete(token);
    return res.status(401).json({ message: "Unauthorized" });
  }
  req.session = session;
  req.token = token;
  next();
}

function requireAdmin(req, res, next) {
  if (req.session.role !== "admin" || !isAdminEmail(req.session.email)) {
    return res.status(403).json({ message: "Admin access required." });
  }
  next();
}

async function sendOtpViaBrevo(email, otp, purpose) {
  if (!BREVO_API_KEY) {
    throw new Error("BREVO_API_KEY is not configured.");
  }

  const res = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "api-key": BREVO_API_KEY
    },
    body: JSON.stringify({
      sender: { email: SENDER_EMAIL, name: SENDER_NAME },
      to: [{ email }],
      subject: `Your ${purpose.toUpperCase()} OTP - Library Management System`,
      htmlContent: `<p>Your OTP for <strong>${purpose}</strong> is: <strong>${otp}</strong></p><p>This OTP is valid for 10 minutes.</p>`
    })
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(errText || "Brevo email send failed.");
  }
}

app.post("/send-otp", async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const loginType = req.body?.loginType === "admin" ? "admin" : "student";
  const mode = req.body?.mode === "register" ? "register" : "login";

  if (!email || !email.includes("@")) {
    return res.status(400).json({ message: "Please enter a valid email address." });
  }

  if (loginType === "admin" && !isAdminEmail(email)) {
    return res.status(403).json({
      message: "Access denied: This email is not authorized for Admin login. Switch to Student."
    });
  }

  const existingMember = findMemberByEmail(email);
  const name = String(req.body?.name || "").trim();
  const phone = normalizePhone(req.body?.phone);
  const role = req.body?.role === "Teacher" ? "Teacher" : "Student";

  if (loginType === "student" && mode === "register") {
    if (!name || !isValidPhone(phone)) {
      return res.status(400).json({
        message: "Enter full name and a valid 10-digit phone number."
      });
    }
    if (existingMember) {
      return res.status(409).json({ message: "Account already exists. Please login with OTP." });
    }
    const duplicatePhoneMember = findMemberByPhone(phone, email);
    if (duplicatePhoneMember) {
      return res.status(409).json({
        message: "This mobile number is already registered with another email. Use 1 mobile number for 1 email."
      });
    }
  }

  if (loginType === "student" && mode === "login" && !existingMember) {
    return res.status(404).json({
      message: "Account not found. Please create an account first."
    });
  }

  const otp = String(crypto.randomInt(100000, 999999));
  const key = `${mode}:${loginType}:${email}`;
  otpStore.set(key, {
    otp,
    loginType,
    mode,
    profile: { name, phone, role },
    expiresAt: Date.now() + OTP_TTL_MS
  });

  try {
    await sendOtpViaBrevo(email, otp, mode === "register" ? "account creation" : loginType);
    return res.json({ message: "OTP sent successfully." });
  } catch (err) {
    return res.status(500).json({ message: err.message || "Failed to send OTP." });
  }
});

app.post("/verify-otp", (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const otp = String(req.body?.otp || "").trim();
  const loginType = req.body?.loginType === "admin" ? "admin" : "student";
  const mode = req.body?.mode === "register" ? "register" : "login";

  if (!email || !isValidOtp(otp)) {
    return res.status(400).json({ verified: false, message: "Enter a valid 6-digit OTP." });
  }

  if (loginType === "admin" && !isAdminEmail(email)) {
    return res.status(403).json({
      verified: false,
      message: "Access denied: Admin login is restricted to authorized admin email."
    });
  }

  let member = findMemberByEmail(email);
  if (loginType === "student" && mode === "login" && !member) {
    return res.status(403).json({
      verified: false,
      message: "No student account found. Create an account before logging in."
    });
  }

  const key = `${mode}:${loginType}:${email}`;
  const record = otpStore.get(key);

  if (!record || record.expiresAt < Date.now()) {
    otpStore.delete(key);
    return res.status(400).json({ verified: false, message: "OTP expired or not found." });
  }

  if (record.otp !== otp) {
    return res.status(400).json({ verified: false, message: "Invalid OTP." });
  }

  otpStore.delete(key);

  if (mode === "register" && !member) {
    const phone = normalizePhone(record.profile.phone);
    if (findMemberByPhone(phone, email)) {
      return res.status(409).json({
        verified: false,
        message: "This mobile number is already registered with another email."
      });
    }
    member = {
      id: "U" + (++store.n.U),
      name: record.profile.name || email.split("@")[0],
      email,
      phone,
      role: record.profile.role || "Student",
      status: "Pending",
      createdAt: Date.now()
    };
    store.members.push(member);
    saveStore(store);
  }

  const assignedRole = loginType === "admin" ? "admin" : "student";
  const token = crypto.randomBytes(32).toString("hex");
  sessionStore.set(token, {
    email,
    role: assignedRole,
    expiresAt: Date.now() + SESSION_TTL_MS
  });

  return res.json({
    verified: true,
    token,
    role: assignedRole,
    email,
    memberStatus: member ? member.status : null
  });
});

app.get("/api/me", requireAuth, (req, res) => {
  const { email, role } = req.session;
  if (role === "admin" && !isAdminEmail(email)) {
    sessionStore.delete(req.token);
    return res.status(403).json({ message: "Admin access revoked." });
  }
  const member = findMemberByEmail(email);
  return res.json({
    email,
    role,
    member: member || null
  });
});

app.post("/api/logout", requireAuth, (req, res) => {
  sessionStore.delete(req.token);
  return res.json({ ok: true });
});

app.get("/api/library", requireAuth, (req, res) => {
  const isAdmin = req.session.role === "admin";
  const email = req.session.email;
  const members = isAdmin
    ? store.members
    : store.members.filter((m) => String(m.email || "").toLowerCase() === email);
  const tx = isAdmin
    ? store.tx.map((t) => Object.assign({}, t, { fine: calcFine(t) }))
    : store.tx
        .filter((t) => String(t.email || "").toLowerCase() === email)
        .map((t) => Object.assign({}, t, { fine: calcFine(t) }));

  return res.json({
    books: store.books,
    members,
    tx,
    n: store.n
  });
});

app.post("/api/members/:id/status", requireAuth, requireAdmin, (req, res) => {
  const member = store.members.find((m) => m.id === req.params.id);
  if (!member) return res.status(404).json({ message: "Member not found." });

  if (member.status === "Approved") {
    return res.json({ ok: true, member, locked: true });
  }

  if (req.body?.status !== "Approved") {
    return res.status(400).json({ message: "Only Approved status is allowed." });
  }

  member.status = "Approved";
  saveStore(store);
  return res.json({ ok: true, member });
});

app.delete("/api/members/:id", requireAuth, requireAdmin, (req, res) => {
  const id = req.params.id;
  const hasOpenLoan = store.tx.some((t) => t.member === id && !t.returned);
  if (hasOpenLoan) {
    return res.status(400).json({ message: "This member has a book. Return it before removing." });
  }
  store.members = store.members.filter((m) => m.id !== id);
  saveStore(store);
  return res.json({ ok: true });
});

app.post("/api/sync", requireAuth, requireAdmin, (req, res) => {
  const incoming = req.body || {};
  if (Array.isArray(incoming.books)) store.books = incoming.books;
  if (Array.isArray(incoming.members)) {
    const existingById = new Map(store.members.map((m) => [m.id, m]));
    const seenPhones = new Set();
    const deduped = [];

    for (const m of incoming.members) {
      const prev = existingById.get(m.id);
      const email = String(m.email || prev?.email || "").trim().toLowerCase();
      const phone = normalizePhone(m.phone || prev?.phone);
      const status = prev?.status === "Approved" || m.status === "Approved" ? "Approved" : "Pending";

      if (phone && seenPhones.has(phone)) {
        const existingSameEmail = deduped.find((x) => x.email === email);
        if (existingSameEmail) continue;
        return res.status(409).json({
          message: `Duplicate mobile number (${phone}) found. Each email must have a unique mobile number.`
        });
      }
      if (phone) seenPhones.add(phone);

      deduped.push(Object.assign({}, prev || {}, m, { email, phone, status }));
    }
    store.members = deduped;
  }
  if (Array.isArray(incoming.tx)) {
    store.tx = incoming.tx.map((t) => Object.assign({}, t, { fine: calcFine(t) }));
  }
  if (incoming.n && typeof incoming.n === "object") {
    store.n = {
      B: Number(incoming.n.B) || store.n.B,
      U: Number(incoming.n.U) || store.n.U,
      I: Number(incoming.n.I) || store.n.I
    };
  }
  saveStore(store);
  return res.json({ ok: true });
});

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
