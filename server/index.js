const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");
const { Pool } = require("pg");

const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "20kb" }));
app.use("/auth", rateLimit({ windowMs: 15 * 60 * 1000, limit: 30 }));
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false
});
const PORT = process.env.PORT || 10000;
const JWT_SECRET = process.env.JWT_SECRET;

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS players (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(20) UNIQUE NOT NULL,
      email VARCHAR(254) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS player_stats (
      player_id BIGINT PRIMARY KEY REFERENCES players(id) ON DELETE CASCADE,
      wins INTEGER NOT NULL DEFAULT 0,
      matches INTEGER NOT NULL DEFAULT 0,
      score BIGINT NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS player_skins (
      player_id BIGINT NOT NULL REFERENCES players(id) ON DELETE CASCADE,
      skin_id VARCHAR(40) NOT NULL,
      unlocked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (player_id, skin_id)
    );
  `);
}

function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  try {
    if (!token || !JWT_SECRET) throw new Error("Unauthorized");
    req.player = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Bitte erneut anmelden." });
  }
}

app.get("/health", (_req, res) => res.json({ ok: true, service: "henrys-shooter-api" }));

app.post("/auth/register", async (req, res) => {
  try {
    const username = String(req.body.username || "").trim();
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return res.status(400).json({ error: "Benutzername: 3–20 Zeichen, nur Buchstaben, Zahlen und _." });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return res.status(400).json({ error: "Bitte eine gültige E-Mail-Adresse eingeben." });
    if (password.length < 8 || password.length > 72) return res.status(400).json({ error: "Das Passwort muss 8–72 Zeichen lang sein." });
    const passwordHash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      "INSERT INTO players (username, email, password_hash) VALUES ($1, $2, $3) RETURNING id, username",
      [username, email, passwordHash]
    );
    const player = result.rows[0];
    await pool.query("INSERT INTO player_stats (player_id) VALUES ($1)", [player.id]);
    const token = jwt.sign({ id: player.id, username: player.username }, JWT_SECRET, { expiresIn: "7d" });
    res.status(201).json({ token, player: { id: player.id, username: player.username } });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "Benutzername oder E-Mail ist bereits vergeben." });
    console.error(error);
    res.status(500).json({ error: "Registrierung momentan nicht möglich." });
  }
});

app.post("/auth/login", async (req, res) => {
  try {
    const login = String(req.body.login || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    const result = await pool.query(
      "SELECT id, username, password_hash FROM players WHERE LOWER(username) = $1 OR email = $1",
      [login]
    );
    const player = result.rows[0];
    if (!player || !(await bcrypt.compare(password, player.password_hash))) return res.status(401).json({ error: "Anmeldedaten stimmen nicht." });
    const token = jwt.sign({ id: player.id, username: player.username }, JWT_SECRET, { expiresIn: "7d" });
    res.json({ token, player: { id: player.id, username: player.username } });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Anmeldung momentan nicht möglich." });
  }
});

app.get("/me", auth, async (req, res) => {
  const result = await pool.query(
    "SELECT p.id, p.username, s.wins, s.matches, s.score FROM players p JOIN player_stats s ON s.player_id = p.id WHERE p.id = $1",
    [req.player.id]
  );
  if (!result.rows[0]) return res.status(404).json({ error: "Spieler nicht gefunden." });
  res.json({ player: result.rows[0] });
});

app.get("/leaderboard", async (_req, res) => {
  const result = await pool.query(
    "SELECT p.username, s.wins, s.matches, s.score FROM players p JOIN player_stats s ON s.player_id = p.id ORDER BY s.wins DESC, s.score DESC LIMIT 100"
  );
  res.json({ leaderboard: result.rows });
});

app.get("/skins", auth, async (req, res) => {
  const result = await pool.query("SELECT skin_id, unlocked_at FROM player_skins WHERE player_id = $1 ORDER BY unlocked_at", [req.player.id]);
  res.json({ skins: result.rows });
});

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "Interner Serverfehler." });
});

initDb().then(() => {
  app.listen(PORT, () => console.log(`HENRYS SHOOTER API läuft auf Port ${PORT}`));
}).catch(error => {
  console.error("Datenbank konnte nicht initialisiert werden:", error);
  process.exit(1);
});
