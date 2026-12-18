import mongoose from "mongoose";
import bcrypt from "bcrypt";
import { User } from "./models/User.js";

const email = process.env.ADMIN_EMAIL;
const password = process.env.ADMIN_PASSWORD;
if (!email || !password) { console.error("ADMIN_EMAIL and ADMIN_PASSWORD required"); process.exit(1); }

await mongoose.connect(process.env.MONGODB_URI);
const passwordHash = await bcrypt.hash(password, 12);
await User.findOneAndUpdate(
  { email: email.trim().toLowerCase() },
  { email: email.trim().toLowerCase(), passwordHash, role: "admin" },
  { upsert: true, new: true }
);
await mongoose.disconnect();