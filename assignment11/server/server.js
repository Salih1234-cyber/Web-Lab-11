import express from "express";
import cors from "cors";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import mongoose from "mongoose";
import { User } from "./models/User.js";
import { Book } from "./models/Book.js";
import { Author } from "./models/Author.js";
import { requestLogger, validateId, requireAuth, requireRole } from "./middleware/auth.js";

const secret = process.env.JWT_SECRET || "";
if (secret.length < 32) {
  console.error("JWT_SECRET must be at least 32 characters");
  process.exit(1);
}

const DUMMY_HASH = await bcrypt.hash("dummy-timing-guard", 12);
const app = express();

// 1. Logger -> 2. CORS -> 3. JSON parser (preflight auth istemez)
app.use(requestLogger);
app.use(cors({ origin: process.env.CLIENT_ORIGIN, allowedHeaders: ["Content-Type", "Authorization"] }));
app.use(express.json());

// Public auth routes
app.post("/api/auth/register", async (req, res, next) => {
  const { email, password } = req.body || {};
  if (typeof email !== "string" || typeof password !== "string") {
    return res.status(400).json({ error: "Email and password must be strings" });
  }
  const normalized = email.trim().toLowerCase();
  const bytes = Buffer.byteLength(password, "utf8");
  if (!normalized.includes("@") || password.length < 8 || bytes > 72) {
    return res.status(400).json({ error: "Invalid email or password length" });
  }
  try {
    const passwordHash = await bcrypt.hash(password, 12);
    const user = await User.create({ email: normalized, passwordHash, role: "user" });
    res.status(201).json({ user });
  } catch (err) {
    if (err.code === 11000) return res.status(409).json({ error: "Email already exists" });
    next(err);
  }
});

app.post("/api/auth/login", async (req, res, next) => {
  const { email, password } = req.body || {};
  if (typeof email !== "string" || typeof password !== "string") {
    return res.status(400).json({ error: "Email and password required" });
  }
  try {
    const user = await User.findOne({ email: email.trim().toLowerCase() }).select("+passwordHash");
    const ok = await bcrypt.compare(password, user ? user.passwordHash : DUMMY_HASH);
    if (!user || !ok) {
      res.set("WWW-Authenticate", "Bearer");
      return res.status(401).json({ error: "Invalid credentials" });
    }
    const token = jwt.sign({ sub: user.id, role: user.role }, secret, {
      algorithm: "HS256",
      expiresIn: process.env.JWT_EXPIRES_IN || "1h"
    });
    res.json({ token, user: user.toJSON() });
  } catch (err) {
    next(err);
  }
});

// Prefix-level auth
app.use("/api/me", requireAuth);
app.use("/api/books", requireAuth);
app.use("/api/stats", requireAuth);
app.use("/api/authors", requireAuth);

app.get("/api/me", (req, res) => res.json({ user: req.user.toJSON() }));

app.get("/api/stats", async (req, res, next) => {
  try {
    const total = await Book.countDocuments({ owner: req.user._id });
    res.json({ total });
  } catch (err) { next(err); }
});

app.get("/api/books", async (req, res, next) => {
  try {
    const books = await Book.find({ owner: req.user._id }).populate("author");
    res.json(books);
  } catch (err) { next(err); }
});

app.get("/api/books/:id", validateId, async (req, res, next) => {
  try {
    const book = await Book.findOne({ _id: req.params.id, owner: req.user._id }).populate("author");
    if (!book) return res.status(404).json({ error: "Not found" });
    res.json(book);
  } catch (err) { next(err); }
});

app.post("/api/books", async (req, res, next) => {
  try {
    const { title, author, genre, rating, tags } = req.body || {};
    const book = await Book.create({ title, author, genre, rating, tags, owner: req.user._id });
    res.status(201).json(book);
  } catch (err) {
    if (err.code === 11000) return res.status(409).json({ error: "Duplicate book" });
    next(err);
  }
});

app.patch("/api/books/:id", validateId, async (req, res, next) => {
  try {
    const { title, author, genre, rating, tags } = req.body || {};
    const book = await Book.findOneAndUpdate(
      { _id: req.params.id, owner: req.user._id },
      { $set: { title, author, genre, rating, tags } },
      { new: true, runValidators: true }
    );
    if (!book) return res.status(404).json({ error: "Not found" });
    res.json(book);
  } catch (err) { next(err); }
});

app.delete("/api/books/:id", validateId, async (req, res, next) => {
  try {
    const book = await Book.findOneAndDelete({ _id: req.params.id, owner: req.user._id });
    if (!book) return res.status(404).json({ error: "Not found" });
    res.status(204).send();
  } catch (err) { next(err); }
});

app.get("/api/authors", async (req, res, next) => {
  try { res.json(await Author.find()); } catch (err) { next(err); }
});
app.post("/api/authors", async (req, res, next) => {
  try { res.status(201).json(await Author.create({ name: req.body.name })); } catch (err) { next(err); }
});
app.patch("/api/authors/:id", validateId, requireRole("admin"), async (req, res, next) => {
  try {
    const a = await Author.findByIdAndUpdate(req.params.id, { name: req.body.name }, { new: true });
    if (!a) return res.status(404).json({ error: "Not found" });
    res.json(a);
  } catch (err) { next(err); }
});
app.delete("/api/authors/:id", validateId, requireRole("admin"), async (req, res, next) => {
  try {
    if (await Book.exists({ author: req.params.id })) return res.status(409).json({ error: "Author has books" });
    const a = await Author.findByIdAndDelete(req.params.id);
    if (!a) return res.status(404).json({ error: "Not found" });
    res.status(204).send();
  } catch (err) { next(err); }
});

// 404 fallback + malformed JSON + 4-arg error handler
app.use("/api", (req, res) => res.status(404).json({ error: "Not found" }));
app.use((err, req, res, next) => {
  if (err.type === "entity.parse.failed") return res.status(400).json({ error: "Malformed JSON" });
  console.error(err);
  res.status(500).json({ error: "Internal server error" });
});

await mongoose.connect(process.env.MONGODB_URI);
app.listen(process.env.PORT || 4000);