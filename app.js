// LeoShop v2 
// Authentification, sessions et contrôle d'accès. À lancer en local (http://localhost:3000).
const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { DatabaseSync } = require("node:sqlite");

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Parseur de cookies minimal
app.use((req, res, next) => {
  req.cookies = {};
  (req.headers.cookie || "").split(";").forEach((c) => {
    const i = c.indexOf("=");
    if (i > 0) req.cookies[c.slice(0, i).trim()] = decodeURIComponent(c.slice(i + 1).trim());
  });
  next();
});

// Base de données en mémoire
const db = new DatabaseSync(":memory:");
db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT, role TEXT)");
// NB : mots de passe encore en clair ici (ce point est traité au jour 4 avec bcrypt).
for (const [e, p, r] of [
  ["admin@leoshop.fr", "Sup3rS3cret!", "admin"],
  ["lea@leoshop.fr", "soleil2024", "client"],
  ["tom@leoshop.fr", "azerty", "client"],
]) db.prepare("INSERT INTO users (email, password, role) VALUES (?, ?, ?)").run(e, p, r);

db.exec("CREATE TABLE orders (id INTEGER PRIMARY KEY, owner TEXT, items TEXT, total INTEGER)");
for (const [o, it, t] of [
  ["lea@leoshop.fr", "Mug Leonis x2", 24],
  ["tom@leoshop.fr", "Pack stickers", 8],
  ["admin@leoshop.fr", "Prototype secret x1", 999],
  ["lea@leoshop.fr", "T-shirt Leonis", 19],
]) db.prepare("INSERT INTO orders (owner, items, total) VALUES (?, ?, ?)").run(o, it, t);

// --- JWT maison (HS256) ---
// CORRECTION : secret fort et aléatoire (en production : variable d'environnement / coffre-fort).
const SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString("hex");
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");

function signJWT(payload) {
  const now = Math.floor(Date.now() / 1000);
  const body = { ...payload, iat: now, exp: now + 3600 }; // CORRECTION : expiration (1 h)
  const h = b64({ alg: "HS256", typ: "JWT" });
  const p = b64(body);
  const sig = crypto.createHmac("sha256", SECRET).update(h + "." + p).digest("base64url");
  return h + "." + p + "." + sig;
}

// CORRECTION : un seul algo accepté (HS256), signature vérifiée, expiration vérifiée, alg:none refusé.
function verifyJWT(token) {
  try {
    const [h, p, sig] = token.split(".");
    if (!h || !p || !sig) return null;                       // il FAUT une signature non vide
    const header = JSON.parse(Buffer.from(h, "base64url").toString());
    if (header.alg !== "HS256") return null;                 // refuse "none" et tout autre algo
    const expected = crypto.createHmac("sha256", SECRET).update(h + "." + p).digest("base64url");
    const a = Buffer.from(sig), b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null; // signature invalide
    const payload = JSON.parse(Buffer.from(p, "base64url").toString());
    if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) return null; // expiré
    return payload;
  } catch (e) { return null; }
}

function current(req) {
  const t = req.cookies.token || (req.headers.authorization || "").replace("Bearer ", "");
  return t ? verifyJWT(t) : null;
}

// Relit TOUJOURS le rôle en base à partir de l'email du jeton (jamais le rôle du jeton).
function roleEnBase(email) {
  const u = db.prepare("SELECT role FROM users WHERE email = ?").get(String(email || ""));
  return u ? u.role : null;
}

// --- Routes ---
app.post("/login", (req, res) => {
  const { email, password } = req.body;
  const u = db.prepare("SELECT * FROM users WHERE email = ? AND password = ?").get(String(email), String(password));
  if (!u) return res.status(401).json({ ok: false, message: "Identifiants incorrects" });
  const token = signJWT({ sub: u.email, role: u.role });
  console.log("LOGIN :", u.email);
  // CORRECTION : cookie HttpOnly (illisible par JS) + SameSite=Strict (anti-CSRF). Ajouter Secure en HTTPS.
  res.setHeader("Set-Cookie", `token=${token}; Path=/; HttpOnly; SameSite=Strict`);
  res.json({ ok: true, token, role: u.role });
});

app.get("/me", (req, res) => {
  const c = current(req);
  if (!c) return res.status(401).json({ ok: false });
  res.json(c);
});

// CORRECTION IDOR : on vérifie que la commande appartient à l'utilisateur (ou qu'il est admin).
app.get("/commande/:id", (req, res) => {
  const c = current(req);
  if (!c) return res.status(401).json({ ok: false });
  const o = db.prepare("SELECT * FROM orders WHERE id = ?").get(Number(req.params.id));
  if (!o) return res.status(404).json({ ok: false });
  const estAdmin = roleEnBase(c.sub) === "admin";
  if (o.owner !== c.sub && !estAdmin) return res.status(403).json({ ok: false, message: "Accès refusé" });
  res.json(o);
});

// CORRECTION élévation : rôle relu EN BASE, jamais pris dans le jeton. Mots de passe non renvoyés.
app.get("/admin", (req, res) => {
  const c = current(req);
  if (!c || roleEnBase(c.sub) !== "admin") {
    return res.status(403).json({ ok: false, message: "Réservé à l'administrateur" });
  }
  const users = db.prepare("SELECT email, role FROM users").all(); // plus de colonne password
  res.json({ ok: true, users });
});

// CORRECTION upload : liste blanche d'extensions, nom nettoyé (pas de ../), taille limitée.
const EXT_AUTORISEES = [".png", ".jpg", ".jpeg", ".gif", ".webp"];
app.post("/avatar", (req, res) => {
  const c = current(req);
  if (!c) return res.status(401).json({ ok: false });
  const { filename, data } = req.body;
  const nom = path.basename(String(filename || ""));        // enlève tout chemin : ../ neutralisé
  const ext = path.extname(nom).toLowerCase();
  if (!EXT_AUTORISEES.includes(ext)) {
    return res.status(400).json({ ok: false, message: "Extension non autorisée" });
  }
  const buf = Buffer.from(data || "", "base64");
  if (buf.length > 1024 * 1024) {                           // limite 1 Mo
    return res.status(400).json({ ok: false, message: "Fichier trop volumineux" });
  }
  const dir = path.join(__dirname, "public", "avatars");
  fs.mkdirSync(dir, { recursive: true });
  const dest = path.join(dir, nom);
  fs.writeFileSync(dest, buf);
  console.log("AVATAR écrit :", dest);
  res.json({ ok: true, path: "/avatars/" + nom });
});

app.listen(3000, () => console.log("LeoShop v2 (corrigé) sur http://localhost:3000"));