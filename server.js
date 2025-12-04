// server.js
import express from "express";
import session from "express-session";
import path from "path";
import fs from "fs";
import helmet from "helmet";
import bcrypt from "bcryptjs";
import dayjs from "dayjs";
import { v4 as uuidv4 } from "uuid";
import dotenv from "dotenv";
import expressLayouts from "express-ejs-layouts";
import crypto from "crypto";
import { fileURLToPath } from "url";

dotenv.config();

const app = express();
const __dirnamePath = path.dirname(fileURLToPath(import.meta.url));

const DATA_DIR = path.join(__dirnamePath, "data");
const DB_PATH = path.join(DATA_DIR, "db.json");

function ensureData() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DB_PATH)) {
    const defaultPlans = [
      { id: "p100", name: "الخطة الأولى", amount: 100, rate_percent: 3, image_url: "", active: true },
      { id: "p500", name: "الخطة الثانية", amount: 500, rate_percent: 5, image_url: "", active: true },
      { id: "p1000", name: "الخطة الثالثة", amount: 1000, rate_percent: 7, image_url: "", active: true },
      { id: "p2000", name: "الخطة الرابعة", amount: 2000, rate_percent: 9, image_url: "", active: true },
      { id: "p3000", name: "الخطة الخامسة", amount: 3000, rate_percent: 11, image_url: "", active: true },
      { id: "p6000", name: "الخطة السادسة", amount: 6000, rate_percent: 13, image_url: "", active: true }
    ];

    const defaultSettings = {
      whatsapp: "",
      telegram: "",
      binance_wallet: "",
      homepage_images: []
    };

    const defaultDb = {
      users: [],
      plans: defaultPlans,
      settings: defaultSettings,
      deposits: [],
      withdrawals: []
    };

    fs.writeFileSync(DB_PATH, JSON.stringify(defaultDb, null, 2));
  }
}

function loadDB() {
  try {
    if (!fs.existsSync(DB_PATH)) {
      ensureData();
    }
    const raw = fs.readFileSync(DB_PATH, "utf-8");
    return JSON.parse(raw);
  } catch (err) {
    console.error("Failed to load DB:", err);
    // إعادة إنشاء DB افتراضية إن فشل
    ensureData();
    return JSON.parse(fs.readFileSync(DB_PATH, "utf-8"));
  }
}

function saveDB(db) {
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}

ensureData();

app.use(helmet());
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirnamePath, "public")));

app.set("view engine", "ejs");
app.set("views", path.join(__dirnamePath, "views"));
app.use(expressLayouts);
app.set("layout", "layout");

const sessionSecret =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");

app.use(
  session({
    secret: sessionSecret,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true }
  })
);

app.use((req, res, next) => {
  const db = loadDB();
  res.locals.settings = db.settings || {};
  res.locals.user = null;
  if (req.session && req.session.userId) {
    const u = db.users.find((x) => x.id === req.session.userId);
    if (u) {
      // نقاط السلامة: لا نمرّر الباسوورد أو الحقول الحساسة إلى القوالب
      res.locals.user = { id: u.id, name: u.name, email: u.email, role: u.role };
    }
  }
  next();
});

function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) return res.redirect("/login");
  next();
}

function requireAdmin(req, res, next) {
  const db = loadDB();
  const u = db.users.find((x) => x.id === (req.session && req.session.userId));
  if (!u || u.role !== "admin") return res.redirect("/");
  next();
}

function computeUserEarnings(userId) {
  const db = loadDB();
  const deposits = db.deposits.filter(d => d.user_id === userId && d.status === "approved" && d.approved_at);
  let total = 0;
  for (const d of deposits) {
    const plan = db.plans.find(p => p.id === d.plan_id);
    if (!plan) continue;
    const days = Math.max(0, dayjs().diff(dayjs(d.approved_at), "day"));
    total += d.amount * (plan.rate_percent / 100) * days;
  }
  const paid = db.withdrawals.filter(w => w.user_id === userId && w.status === "approved").reduce((a,b) => a + (b.amount||0), 0);
  return { total, available: Math.max(0, total - paid) };
}

// ROUTES
app.get("/", (req, res) => {
  const db = loadDB();
  res.render("index", { plans: db.plans.filter(p => p.active) });
});

app.get("/register", (req, res) => res.render("register", { error: null }));

app.post("/register", (req, res) => {
  const { name, email, password, phone } = req.body;
  if (!name || !email || !password) return res.render("register", { error: "يرجى إدخال جميع الحقول" });

  const db = loadDB();
  const lower = (email||"").toLowerCase();
  if (db.users.find(u => (u.email||"").toLowerCase() === lower)) {
    return res.render("register", { error: "البريد مستخدم بالفعل" });
  }

  const user = {
    id: uuidv4(),
    name,
    email,
    phone: phone || "",
    password_hash: bcrypt.hashSync(password, 10),
    role: db.users.length === 0 ? "admin" : "user",
    created_at: new Date().toISOString()
  };

  db.users.push(user);
  saveDB(db);

  req.session.userId = user.id;
  res.redirect("/dashboard");
});

app.get("/login", (req, res) => res.render("login", { error: null }));

app.post("/login", (req, res) => {
  const { email, password } = req.body;
  const db = loadDB();
  const lower = (email||"").toLowerCase();
  const u = db.users.find(x => (x.email||"").toLowerCase() === lower);
  if (!u || !bcrypt.compareSync(password||"", u.password_hash)) {
    return res.render("login", { error: "بيانات الدخول غير صحيحة" });
  }
  req.session.userId = u.id;
  res.redirect("/dashboard");
});

app.get("/dashboard", requireAuth, (req, res) => {
  const db = loadDB();
  const u = db.users.find(x => x.id === req.session.userId);
  if (!u) return res.redirect("/login");
  res.render("dashboard_user", {
    user: { id: u.id, name: u.name, email: u.email, role: u.role },
    plans: db.plans,
    deposits: db.deposits.filter(d => d.user_id === u.id),
    withdrawals: db.withdrawals.filter(w => w.user_id === u.id),
    earnings: computeUserEarnings(u.id)
  });
});

// Admin routes (نماذج فقط)
app.get("/admin", requireAuth, requireAdmin, (req, res) => {
  const db = loadDB();
  res.render("admin/index", {
    pendingDeposits: db.deposits.filter(d => d.status === "pending").length,
    pendingWithdrawals: db.withdrawals.filter(w => w.status === "pending").length
  });
});

// START
const PORT = process.env.PORT || 3000;
app.listen(PORT, "0.0.0.0", () => {
  console.log(`Server running on port ${PORT}`);
});
