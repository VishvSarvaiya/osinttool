const functions = require("firebase-functions");
const express = require("express");

const app = express();
app.use(express.json());

app.get("/test", (_req, res) => {
  res.send("Backend working OK");
});

app.get("/health", (_req, res) => {
  res.json({ ok: true, service: "firebase-functions" });
});

// Compatibility routes when frontend requests /api/* directly.
app.get("/api/test", (_req, res) => {
  res.send("Backend working OK");
});

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, service: "firebase-functions" });
});

exports.api = functions.https.onRequest(app);
