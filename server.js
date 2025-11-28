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
    const defaultDb = { users: [], plans: defaultPlans, settings: defaultSettings, deposits: [], withdrawals: [] };
    fs.writeFileSync(DB_PATH, JSON.stringify(defaultDb, null, 2));
  }
}

function loadDB() {
  const raw = fs.readFileSync(DB_PATH, "utf-8");
  return JSON.parse(raw);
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

const sessionSecret = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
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
  res.locals.settings = db.settings;
  res.locals.user = null;
  if (req.session.userId) {
    const u = db.users.find((x) => x.id === req.session.userId);
    if (u) res.locals.user = { id: u.id, name: u.name, email: u.email, role: u.role };
  }
  next();
});

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.redirect("/login");
  next();
}

function requireAdmin(req, res, next) {
  const db = loadDB();
  const u = db.users.find((x) => x.id === req.session.userId);
  if (!u || u.role !== "admin") return res.redirect("/");
  next();
}

function computeUserEarnings(userId) {
  const db = loadDB();
  const deposits = db.deposits.filter((d) => d.user_id === userId && d.status === "approved" && d.approved_at);
  let total = 0;
  for (const d of deposits) {
    const plan = db.plans.find((p) => p.id === d.plan_id);
    if (!plan) continue;
    const days = Math.max(0, dayjs().diff(dayjs(d.approved_at), "day"));
    const daily = (plan.rate_percent || 0) / 100;
    total += d.amount * daily * days;
  }
  const paid = db.withdrawals.filter((w) => w.user_id === userId && w.status === "approved").reduce((a, b) => a + b.amount, 0);
  const available = Math.max(0, total - paid);
  return { total, available };
}

app.get("/", (req, res) => {
  const db = loadDB();
  const plans = db.plans.filter((p) => p.active);
  res.render("index", { plans });
});

app.get("/register", (req, res) => {
  res.render("register", { error: null });
});

app.post("/register", (req, res) => {
  const { name, email, password, phone } = req.body;
  const db = loadDB();
  if (!name || !email || !password) return res.render("register", { error: "يرجى إدخال جميع الحقول" });
  if (db.users.find((u) => u.email.toLowerCase() === email.toLowerCase())) return res.render("register", { error: "البريد مسجل مسبقاً" });
  const hash = bcrypt.hashSync(password, 10);
  const role = db.users.length === 0 ? "admin" : "user";
  const user = { id: uuidv4(), name, email, phone: phone || "", password_hash: hash, role, created_at: new Date().toISOString() };
  db.users.push(user);
  saveDB(db);
  req.session.userId = user.id;
  res.redirect("/dashboard");
});

app.get("/login", (req, res) => {
  res.render("login", { error: null });
});

app.post("/login", (req, res) => {
  const { email, password } = req.body;
  const db = loadDB();
  const u = db.users.find((x) => x.email.toLowerCase() === (email || "").toLowerCase());
  if (!u) return res.render("login", { error: "بيانات الدخول غير صحيحة" });
  const ok = bcrypt.compareSync(password || "", u.password_hash);
  if (!ok) return res.render("login", { error: "بيانات الدخول غير صحيحة" });
  req.session.userId = u.id;
  res.redirect("/dashboard");
});

app.get("/logout", (req, res) => {
  req.session.destroy(() => {
    res.redirect("/");
  });
});

app.get("/dashboard", requireAuth, (req, res) => {
  const db = loadDB();
  const u = db.users.find((x) => x.id === req.session.userId);
  const plans = db.plans.filter((p) => p.active);
  const deposits = db.deposits.filter((d) => d.user_id === u.id).sort((a, b) => b.created_at.localeCompare(a.created_at));
  const withdrawals = db.withdrawals.filter((w) => w.user_id === u.id).sort((a, b) => b.created_at.localeCompare(a.created_at));
  const earnings = computeUserEarnings(u.id);
  res.render("dashboard_user", { user: u, plans, deposits, withdrawals, earnings });
});

app.get("/deposit/:planId", requireAuth, (req, res) => {
  const db = loadDB();
  const plan = db.plans.find((p) => p.id === req.params.planId);
  if (!plan || !plan.active) return res.redirect("/");
  res.render("deposit", { plan, wallet: db.settings.binance_wallet, error: null });
});

app.post("/deposit/:planId", requireAuth, (req, res) => {
  const db = loadDB();
  const plan = db.plans.find((p) => p.id === req.params.planId);
  if (!plan || !plan.active) return res.redirect("/");
  const tx_id = (req.body.tx_id || "").trim();
  const deposit = { id: uuidv4(), user_id: req.session.userId, plan_id: plan.id, amount: plan.amount, tx_id, status: "pending", created_at: new Date().toISOString(), approved_at: null };
  db.deposits.push(deposit);
  saveDB(db);
  res.redirect("/dashboard");
});

app.post("/withdraw", requireAuth, (req, res) => {
  const { amount, method_info } = req.body;
  const db = loadDB();
  const u = db.users.find((x) => x.id === req.session.userId);
  const earnings = computeUserEarnings(u.id);
  const a = Number(amount || 0);
  if (!a || a <= 0) return res.redirect("/dashboard");
  if (a > earnings.available) return res.redirect("/dashboard");
  const w = { id: uuidv4(), user_id: u.id, amount: a, method_info: method_info || "", status: "pending", created_at: new Date().toISOString(), approved_at: null };
  db.withdrawals.push(w);
  saveDB(db);
  res.redirect("/dashboard");
});

app.get("/admin", requireAuth, requireAdmin, (req, res) => {
  const db = loadDB();
  const pendingDeposits = db.deposits.filter((d) => d.status === "pending").length;
  const pendingWithdrawals = db.withdrawals.filter((w) => w.status === "pending").length;
  res.render("admin/index", { pendingDeposits, pendingWithdrawals });
});

app.get("/admin/plans", requireAuth, requireAdmin, (req, res) => {
  const db = loadDB();
  res.render("admin/plans", { plans: db.plans, error: null });
});

app.post("/admin/plans", requireAuth, requireAdmin, (req, res) => {
  const db = loadDB();
  for (const p of db.plans) {
    const name = req.body[`name_${p.id}`];
    const rate = Number(req.body[`rate_${p.id}`] || p.rate_percent);
    const active = req.body[`active_${p.id}`] === "on";
    const image_url = req.body[`image_${p.id}`] || "";
    p.name = name || p.name;
    p.rate_percent = rate;
    p.active = active;
    p.image_url = image_url;
  }
  saveDB(db);
  res.redirect("/admin/plans");
});

app.get("/admin/deposits", requireAuth, requireAdmin, (req, res) => {
  const db = loadDB();
  const list = db.deposits
    .map((d) => {
      const u = db.users.find((x) => x.id === d.user_id);
      const p = db.plans.find((x) => x.id === d.plan_id);
      return { ...d, user_name: u ? u.name : "", plan_name: p ? p.name : "" };
    })
    .sort((a, b) => b.created_at.localeCompare(a.created_at));
  res.render("admin/deposits", { deposits: list });
});

app.post("/admin/deposits/:id/approve", requireAuth, requireAdmin, (req, res) => {
  const db = loadDB();
  const d = db.deposits.find((x) => x.id === req.params.id);
  if (d) {
    d.status = "approved";
    d.approved_at = new Date().toISOString();
    saveDB(db);
  }
  res.redirect("/admin/deposits");
});

app.post("/admin/deposits/:id/reject", requireAuth, requireAdmin, (req, res) => {
  const db = loadDB();
  const d = db.deposits.find((x) => x.id === req.params.id);
  if (d) {
    d.status = "rejected";
    saveDB(db);
  }
  res.redirect("/admin/deposits");
});

app.get("/admin/withdrawals", requireAuth, requireAdmin, (req, res) => {
  const db = loadDB();
  const list = db.withdrawals
    .map((w) => {
      const u = db.users.find((x) => x.id === w.user_id);
      return { ...w, user_name: u ? u.name : "" };
    })
    .sort((a, b) => b.created_at.localeCompare(a.created_at));
  res.render("admin/withdrawals", { withdrawals: list });
});

app.post("/admin/withdrawals/:id/approve", requireAuth, requireAdmin, (req, res) => {
  const db = loadDB();
  const w = db.withdrawals.find((x) => x.id === req.params.id);
  if (w) {
    w.status = "approved";
    w.approved_at = new Date().toISOString();
    saveDB(db);
  }
  res.redirect("/admin/withdrawals");
});

app.post("/admin/withdrawals/:id/reject", requireAuth, requireAdmin, (req, res) => {
  const db = loadDB();
  const w = db.withdrawals.find((x) => x.id === req.params.id);
  if (w) {
    w.status = "rejected";
    saveDB(db);
  }
  res.redirect("/admin/withdrawals");
});

app.get("/admin/settings", requireAuth, requireAdmin, (req, res) => {
  const db = loadDB();
  res.render("admin/settings", { settings: db.settings });
});

app.post("/admin/settings", requireAuth, requireAdmin, (req, res) => {
  const db = loadDB();
  db.settings.whatsapp = req.body.whatsapp || "";
  db.settings.telegram = req.body.telegram || "";
  db.settings.binance_wallet = req.body.binance_wallet || "";
  const images = (req.body.homepage_images || "").split("\n").map((x) => x.trim()).filter((x) => x);
  db.settings.homepage_images = images;
  saveDB(db);
  res.redirect("/admin/settings");
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
