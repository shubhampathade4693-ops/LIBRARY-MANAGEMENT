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

async function sendOtpViaBrevo(toEmail, otp) {
  const apiKey = (process.env.BREVO_API_KEY || "").trim();
  const senderEmail = (process.env.MAIL_FROM || "").trim();
  const senderName = (process.env.MAIL_FROM_NAME || "Library Management System").trim();

  if (!apiKey || !senderEmail) {
    throw new Error("BREVO_API_KEY किंवा MAIL_FROM सेट केलेला नाही.");
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);

  try {
    const response = await fetch("https://api.brevo.com/v3/smtp/email", {
      method: "POST",
      headers: {
        "accept": "application/json",
        "api-key": apiKey,
        "content-type": "application/json"
      },
      body: JSON.stringify({
        sender: {
          name: senderName,
          email: senderEmail
        },
        to: [{ email: toEmail }],
        subject: "Library Management System - Login OTP",
        textContent: `तुमचा 6-अंकी OTP: ${otp} (हा OTP 5 मिनिटांसाठी वैध आहे.)`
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

app.post("/send-otp", async (req, res) => {
  const email = (req.body?.email || "").trim().toLowerCase();
  if (!email) {
    return res.status(400).json({ message: "Email आवश्यक आहे." });
  }

  const otp = String(crypto.randomInt(100000, 1000000));
  otpStore.set(email, {
    otp,
    expiresAt: Date.now() + OTP_TTL_MS
  });

  try {
    await sendOtpViaBrevo(email, otp);
    return res.json({ message: "OTP ईमेलवर पाठवला आहे." });
  } catch (err) {
    console.error("Send OTP error:", err);
    return res.status(500).json({ message: "OTP पाठवता आला नाही." });
  }
});

app.post("/verify-otp", (req, res) => {
  const email = (req.body?.email || "").trim().toLowerCase();
  const otp = String(req.body?.otp || "").trim();

  const record = otpStore.get(email);
  if (!record) {
    return res.status(400).json({ verified: false, message: "OTP सापडला नाही; पुन्हा पाठवा." });
  }

  if (Date.now() > record.expiresAt) {
    otpStore.delete(email);
    return res.status(400).json({ verified: false, message: "OTP ची मुदत संपली आहे." });
  }

  if (record.otp !== otp) {
    return res.status(400).json({ verified: false, message: "OTP चुकीचा आहे." });
  }

  otpStore.delete(email);
  return res.json({ verified: true, message: "OTP verified successfully!" });
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
