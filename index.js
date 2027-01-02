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

function findMemberByEmail(email) {
  return store.members.find((m) => String(m.email || "").toLowerCase() === email);
}

function isValidPhone(phone) {
  return /^[6-9][0-9]{9}$/.test(String(phone || "").trim());
}

function isValidOtp(otp) {
  return /^[0-9]{6}$/.test(String(otp || "").trim());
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
  const phone = String(req.body?.phone || "").trim();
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
    member = {
      id: "U" + (++store.n.U),
      name: record.profile.name || email.split("@")[0],
      email,
      phone: record.profile.phone,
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
    ? store.tx
    : store.tx.filter((t) => String(t.email || "").toLowerCase() === email);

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
    store.members = incoming.members.map((m) => {
      const prev = existingById.get(m.id);
      const status = prev?.status === "Approved" || m.status === "Approved" ? "Approved" : "Pending";
      return Object.assign({}, m, { status });
    });
  }
  if (Array.isArray(incoming.tx)) store.tx = incoming.tx;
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
