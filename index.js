import express from "express";
import crypto from "crypto";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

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

const otpStore = new Map();
const sessionStore = new Map();

app.use(express.json());
app.use(express.static(__dirname));

function isAdminEmail(email) {
  return ADMIN_EMAILS.includes(String(email || "").trim().toLowerCase());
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

async function sendOtpViaBrevo(email, otp, loginType) {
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
      subject: `Your ${loginType.toUpperCase()} Login OTP - Library Management System`,
      htmlContent: `<p>Your OTP for <strong>${loginType}</strong> login is: <strong>${otp}</strong></p><p>This OTP is valid for 10 minutes.</p>`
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

  if (!email || !email.includes("@")) {
    return res.status(400).json({ message: "Please enter a valid email address." });
  }

  if (loginType === "admin" && !isAdminEmail(email)) {
    return res.status(403).json({
      message: "Access denied: This email is not authorized for Admin login. Switch to Student."
    });
  }

  const otp = String(crypto.randomInt(100000, 999999));
  otpStore.set(`${loginType}:${email}`, {
    otp,
    loginType,
    expiresAt: Date.now() + OTP_TTL_MS
  });

  try {
    await sendOtpViaBrevo(email, otp, loginType);
    return res.json({ message: "OTP sent successfully." });
  } catch (err) {
    return res.status(500).json({ message: err.message || "Failed to send OTP." });
  }
});

app.post("/verify-otp", (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const otp = String(req.body?.otp || "").trim();
  const loginType = req.body?.loginType === "admin" ? "admin" : "student";

  if (!email || !otp) {
    return res.status(400).json({ verified: false, message: "Email and OTP are required." });
  }

  if (loginType === "admin" && !isAdminEmail(email)) {
    return res.status(403).json({
      verified: false,
      message: "Access denied: Admin login is restricted to authorized admin email."
    });
  }

  const key = `${loginType}:${email}`;
  const record = otpStore.get(key);

  if (!record || record.expiresAt < Date.now()) {
    otpStore.delete(key);
    return res.status(400).json({ verified: false, message: "OTP expired or not found." });
  }

  if (record.otp !== otp) {
    return res.status(400).json({ verified: false, message: "Invalid OTP." });
  }

  otpStore.delete(key);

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
    email
  });
});

app.get("/api/me", requireAuth, (req, res) => {
  const { email, role } = req.session;
  if (role === "admin" && !isAdminEmail(email)) {
    sessionStore.delete(req.token);
    return res.status(403).json({ message: "Admin access revoked." });
  }
  return res.json({ email, role });
});

app.post("/api/logout", requireAuth, (req, res) => {
  sessionStore.delete(req.token);
  return res.json({ ok: true });
});

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
