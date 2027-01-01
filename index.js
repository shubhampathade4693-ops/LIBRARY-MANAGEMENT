const express = require("express");
const cors = require("cors");
require("dotenv").config();
const crypto = require("crypto");
const path = require("path");

const app = express();

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));
app.use(express.static(__dirname));

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "login.html"));
});

const otpStore = new Map();
const OTP_TTL_MS = 5 * 60 * 1000;

const sessions = new Map();
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

const ADMIN_EMAILS = new Set(
  (process.env.ADMIN_EMAILS || "")
    .split(",")
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean)
);

function resolveRole(email) {
  const normalized = String(email || "").trim().toLowerCase();
  return ADMIN_EMAILS.has(normalized) ? "admin" : "student";
}

// Temporary in-memory store (move to Render Disk or a database for persistence)
const books = [];
const students = new Map(); // email -> { email, name, mobile, mobileLinkedViaEmail, role, createdAt }

function normalizeIndianMobile(raw) {
  const digits = String(raw || "").replace(/\D/g, "");
  const ten = digits.length === 12 && digits.startsWith("91") ? digits.slice(2) : digits;
  return /^[6-9]\d{9}$/.test(ten) ? `+91${ten}` : null;
}

async function sendOtpViaBrevo(toEmail, otp, subjectSuffix = "Login OTP") {
  const apiKey = (process.env.BREVO_API_KEY || "").trim();
  const senderEmail = (process.env.MAIL_FROM || "").trim();
  const senderName = (process.env.MAIL_FROM_NAME || "Library Management System").trim();

  if (!apiKey || !senderEmail) {
    throw new Error("BREVO_API_KEY or MAIL_FROM is not configured.");
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);

  try {
    const response = await fetch("https://api.brevo.com/v3/smtp/email", {
      method: "POST",
      headers: {
        accept: "application/json",
        "api-key": apiKey,
        "content-type": "application/json"
      },
      body: JSON.stringify({
        sender: {
          name: senderName,
          email: senderEmail
        },
        to: [{ email: toEmail }],
        subject: `Library Management System - ${subjectSuffix}`,
        textContent: `Your 6-digit OTP is: ${otp} (Valid for 5 minutes.)`
      }),
      signal: controller.signal
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(`Brevo API ${response.status}: ${JSON.stringify(data)}`);
    }
  } finally {
    clearTimeout(timeout);
  }
}

function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  const session = sessions.get(token);

  if (!session || Date.now() > session.expiresAt) {
    sessions.delete(token);
    return res.status(401).json({ message: "Authentication is required." });
  }

  req.user = session;
  req.authToken = token;
  next();
}

function requireAdmin(req, res, next) {
  if (req.user?.role !== "admin") {
    return res.status(403).json({ message: "Admin access only." });
  }
  next();
}

app.post("/send-otp", async (req, res) => {
  const email = (req.body?.email || "").trim().toLowerCase();
  if (!email) {
    return res.status(400).json({ message: "Email is required." });
  }

  const otp = String(crypto.randomInt(100000, 1000000));
  otpStore.set(email, {
    otp,
    expiresAt: Date.now() + OTP_TTL_MS
  });

  try {
    await sendOtpViaBrevo(email, otp, "Login OTP");
    return res.json({ message: "OTP sent to your email." });
  } catch (err) {
    console.error("Send OTP error:", err);
    return res.status(500).json({ message: "Failed to send OTP." });
  }
});

app.post("/verify-otp", (req, res) => {
  const email = (req.body?.email || "").trim().toLowerCase();
  const otp = String(req.body?.otp || "").trim();

  const record = otpStore.get(email);
  if (!record) {
    return res.status(400).json({ verified: false, message: "OTP not found; please request a new one." });
  }

  if (Date.now() > record.expiresAt) {
    otpStore.delete(email);
    return res.status(400).json({ verified: false, message: "OTP has expired." });
  }

  if (record.otp !== otp) {
    return res.status(400).json({ verified: false, message: "Invalid OTP." });
  }

  otpStore.delete(email);

  // Role is always derived server-side from ADMIN_EMAILS, never from req.body
  const role = resolveRole(email);
  const token = crypto.randomBytes(24).toString("hex");

  sessions.set(token, {
    email,
    role,
    expiresAt: Date.now() + SESSION_TTL_MS
  });

  if (!students.has(email)) {
    students.set(email, {
      email,
      name: email.split("@")[0],
      mobile: null,
      mobileLinkedViaEmail: false,
      role,
      createdAt: new Date().toISOString()
    });
  } else {
    students.get(email).role = role;
  }

  return res.json({
    verified: true,
    message: "OTP verified successfully!",
    token,
    email,
    role
  });
});

// Verify the active session token and return the server-derived role
app.get("/api/me", requireAuth, (req, res) => {
  return res.json({
    email: req.user.email,
    role: req.user.role
  });
});

// Revoke the active session token on logout
app.post("/api/logout", requireAuth, (req, res) => {
  if (req.authToken) {
    sessions.delete(req.authToken);
  }
  return res.json({ message: "Logged out successfully." });
});

// Both Admin and Student can view books and available copies
app.get("/api/books", requireAuth, (req, res) => {
  return res.json({
    role: req.user.role,
    books
  });
});

// Only Admin can add new books
app.post("/api/books", requireAuth, requireAdmin, (req, res) => {
  const title = String(req.body?.title || "").trim();
  const copies = Number(req.body?.copies ?? 1);

  if (!title || !Number.isFinite(copies) || copies < 0) {
    return res.status(400).json({ message: "Please provide a book title and a valid copy count." });
  }

  const book = {
    id: crypto.randomUUID(),
    title,
    totalCopies: copies,
    availableCopies: copies
  };
  books.push(book);
  return res.status(201).json({ book });
});

// Only Admin can view the student list
app.get("/api/students", requireAuth, requireAdmin, (req, res) => {
  return res.json({ students: Array.from(students.values()) });
});

// Link a mobile number for contact after email login (no SMS OTP)
app.post("/api/profile/mobile", requireAuth, (req, res) => {
  const normalized = normalizeIndianMobile(req.body?.mobile);
  if (!normalized) {
    return res.status(400).json({ message: "Please enter a valid 10-digit mobile number." });
  }

  const current = students.get(req.user.email) || {
    email: req.user.email,
    name: req.user.email.split("@")[0],
    role: req.user.role,
    createdAt: new Date().toISOString()
  };

  current.mobile = normalized;
  current.mobileLinkedViaEmail = true;
  students.set(req.user.email, current);

  return res.json({ message: "Mobile number saved for contact.", mobile: normalized });
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
