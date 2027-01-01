const express = require("express");
const cors = require("cors");
require("dotenv").config();
const nodemailer = require("nodemailer");
const crypto = require("crypto");
const path = require("path");

const transporter = nodemailer.createTransport({
    service: "gmail",
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    }
});

const app = express();

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

// Root route -> login.html
app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "public", "login.html"));
});

// Store OTP temporarily
const otpStore = {};

// Send OTP API
app.post("/send-otp", async (req, res) => {
    const email = req.body.email?.trim().toLowerCase();

    if (!email) {
        return res.status(400).json({
            message: "Email is required"
        });
    }

    if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
        return res.status(500).json({
            message: "Email service is not configured on server"
        });
    }

    const otp = crypto.randomInt(100000, 1000000).toString();

    try {
        await transporter.sendMail({
            from: process.env.EMAIL_USER,
            to: email,
            subject: "Library Management System - OTP",
            text: `Your OTP is ${otp}. It is valid for 5 minutes.`
        });

        otpStore[email] = {
            otp: otp,
            expiresAt: Date.now() + 5 * 60 * 1000
        };

        res.json({
            message: "OTP sent successfully!"
        });
    } catch (error) {
        console.log("Email Error:", error.message);
        res.status(500).json({
            message: "Failed to send OTP"
        });
    }
});

// Verify OTP API
app.post("/verify-otp", (req, res) => {
    const email = req.body.email?.trim().toLowerCase();
    const otp = req.body.otp?.toString().trim();

    if (!email || !otp) {
        return res.status(400).json({ verified: false, message: "Email and OTP are required" });
    }

    const record = otpStore[email];
    if (!record) {
        return res.status(400).json({ verified: false, message: "OTP not found. Please request again." });
    }

    if (Date.now() > record.expiresAt) {
        delete otpStore[email];
        return res.status(400).json({ verified: false, message: "OTP expired. Please request again." });
    }

    if (record.otp !== otp) {
        return res.status(400).json({ verified: false, message: "Invalid OTP" });
    }

    delete otpStore[email];
    res.json({ verified: true, message: "OTP verified successfully!" });
});

const PORT = process.env.PORT || 5000;

app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on port ${PORT}`);
});
