#!/usr/bin/env node
/**
 * Green Earth / CleanMap sync server.
 * Zero dependencies: node server.js
 *
 * Serves the app at / and a small JSON API at /api/*.
 * Data lives in ./data.json next to this file (atomic writes).
 */
"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const PORT = process.env.PORT || 3000;
// Serve the app from this folder if it contains index.html, otherwise from the parent.
const ROOT = process.env.WEB_ROOT ||
  (fs.existsSync(path.join(__dirname, "index.html")) ? __dirname : path.resolve(__dirname, ".."));
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, "data.json");
const MAX_BODY = 4 * 1024 * 1024; // 4 MB per request (photos are compressed client-side)

/* ---------------- storage ---------------- */
const empty = () => ({ v: 1, users: {}, posts: [], cleanups: [], notifications: [], tokens: {}, updatedAt: Date.now() });
let db = empty();

function load() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
      db = Object.assign(empty(), parsed);
      db.users = db.users || {};
      db.tokens = db.tokens || {};
      db.notifications = db.notifications || [];
    }
  } catch (e) {
    console.error("Could not read data.json, starting empty:", e.message);
  }
}
let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    try {
      const tmp = DATA_FILE + ".tmp";
      try {
        fs.writeFileSync(tmp, JSON.stringify(db));
        fs.renameSync(tmp, DATA_FILE);
      } catch (e) {
        // some hosted filesystems disallow atomic rename — fall back to a direct write
        fs.writeFileSync(DATA_FILE, JSON.stringify(db));
      }
    } catch (e) {
      console.error("Could not persist data:", e.message);
    }
  }, 120);
}

/* ---------------- helpers ---------------- */
const json = (res, code, body, origin) => {
  const payload = JSON.stringify(body);
  res.writeHead(code, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": origin || "*",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
  });
  res.end(payload);
};

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error("Payload too large"), { code: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8"))); }
      catch { reject(Object.assign(new Error("Invalid JSON"), { code: 400 })); }
    });
    req.on("error", reject);
  });
}

const USERNAME_RE = /^[a-zA-Z0-9._-]{3,24}$/;

/* ---------------- content moderation ---------------- */
const RESERVED_NAMES = new Set([
  "admin", "administrator", "moderator", "mod", "support", "staff", "official", "system",
  "root", "security", "help", "greenearth", "cleanmap", "owner", "team", "helpdesk",
  "verified", "admin1", "administrator1",
]);

function normalizeForModeration(input) {
  return String(input || "")
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[0@]/g, "o")
    .replace(/1/g, "i")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/[5$]/g, "s")
    .replace(/7/g, "t")
    .replace(/8/g, "b")
    .replace(/9/g, "g");
}

const collapseRepeats = (s) => s.replace(/(.)\1+/g, "$1");

const STRONG_WORDS = [
  "nigger", "nigga", "faggot", "fagot", "retard", "tranny", "kike", "wetback", "chink",
  "raghead", "towelhead", "gook", "beaner", "cunt", "twat", "asshole", "arsehole",
  "dumbass", "jackass", "blowjob", "handjob", "masturbat", "porn", "hentai", "orgasm",
  "boobies", "titties", "nipples", "penis", "vagina", "pussy", "sperm", "jizz",
  "fuck", "shit", "bitch", "bastard", "wanker", "tosser", "bollocks", "bollock",
  "rape", "rapist", "pedo", "paedo", "molest", "incest", "bestiality", "zoophile",
  "nazi", "hitler", "isis", "whore", "slut", "hooker", "douche", "nude", "nudes",
  "naked", "sexcam", "gypsy", "kill yourself",
];

/* words only blocked when they stand alone — they occur inside innocent names */
const WEAK_WORDS = [
  "ass", "cum", "anal", "anus", "cock", "dick", "tits", "boob", "coon", "spic",
  "paki", "fuk", "kys", "prick", "escort", "bimbo",
];

/* innocent words that contain a strong fragment */
const SAFE_PARTS = ["shiitake", "shitake", "grape", "drape", "scrape"];

function moderationError(rawName) {
  const normalized = normalizeForModeration(rawName);
  const tokens = normalized.split(/[^a-z0-9]+/).filter(Boolean);
  const compact = normalized.replace(/[^a-z0-9]/g, "");
  let scrubbed = compact;
  for (const safe of SAFE_PARTS) scrubbed = scrubbed.split(safe).join("|");
  const flat = collapseRepeats(scrubbed);

  for (const word of STRONG_WORDS) {
    const simple = word.replace(/[^a-z]/g, "");
    if (simple && (scrubbed.includes(simple) || flat.includes(simple))) {
      return "That username contains language we don’t allow. Please choose another.";
    }
  }
  for (const word of WEAK_WORDS) {
    if (tokens.some((t) => {
      const c = collapseRepeats(t);
      return t === word || c === word || c === collapseRepeats(word);
    })) {
      return "That username contains language we don’t allow. Please choose another.";
    }
  }
  for (const token of tokens) {
    if (RESERVED_NAMES.has(token) || RESERVED_NAMES.has(collapseRepeats(token))) {
      return "That username is reserved. Please choose something personal to you.";
    }
  }
  if (/^(.)\1{3,}$/.test(compact)) return "That username doesn’t look like a name. Please choose another.";
  if (compact.includes("http") || compact.includes("www.")) return "Links aren’t allowed in usernames.";
  if (/^\d+$/.test(compact)) return "Usernames can’t be only numbers.";
  return null;
}

/* optional third-party image moderation: set MODERATION_URL (and MODERATION_KEY) */
async function moderateImage(image) {
  const url = process.env.MODERATION_URL;
  if (!url) return { safe: true, skipped: true };
  try {
    const r = await fetch(url, {
      method: "POST",
      headers: Object.assign({ "Content-Type": "application/json" },
        process.env.MODERATION_KEY ? { Authorization: "Bearer " + process.env.MODERATION_KEY } : {}),
      body: JSON.stringify({ image }),
      signal: AbortSignal.timeout(12000),
    });
    if (!r.ok) return { safe: false, reason: "The photo could not be checked right now. Please try again." };
    const j = await r.json();
    const safe = j.safe === true || j.moderation === "safe" || (Array.isArray(j.results) && j.results.every((x) => x.safe !== false));
    return { safe, reason: j.reason || null };
  } catch (e) {
    return { safe: false, reason: "The photo could not be checked right now. Please try again." };
  }
}
const hashPassword = (password, salt) =>
  crypto.pbkdf2Sync(password, salt, 150000, 32, "sha256").toString("hex");

function requireUser(token) {
  const key = db.tokens[token];
  if (!key) return null;
  return db.users[key] || null;
}

const publicUser = (u) => ({ key: u.key, username: u.username, country: u.country, area: u.area, createdAt: u.createdAt });
const stripPost = (p) => {
  const out = {
    id: p.id, authorId: p.authorId, authorName: p.authorName, country: p.country, area: p.area,
    lat: p.lat, lng: p.lng, photo: p.photo, note: p.note, title: p.title, category: p.category,
    status: p.status, support: p.support || [], createdAt: p.createdAt,
    visibility: p.visibility || "public",
  };
  if (p.verifiedAt) out.verifiedAt = p.verifiedAt;
  if (p.visibility === "private") out.shareToken = p.shareToken;
  out.reportCount = (p.reports || []).length;
  if (p.hidden) out.hidden = true;
  return out;
};
const statePayload = (viewerKey) => {
  const posts = db.posts.filter((p) => {
    if (p.hidden && p.authorId !== viewerKey) return false;
    return p.visibility !== "private" || p.authorId === viewerKey;
  });
  const ids = new Set(posts.map((p) => p.id));
  return {
    users: Object.values(db.users).map(publicUser),
    posts: posts.map(stripPost),
    cleanups: db.cleanups.filter((c) => ids.has(c.postId)),
    updatedAt: db.updatedAt,
    serverTime: Date.now(),
  };
};

let notifySeq = 0;
function notify(userId, type, title, body, extra = {}) {
  if (!userId) return;
  const n = {
    id: "n_" + Date.now().toString(36) + (++notifySeq),
    userId, type, title, body,
    postId: extra.postId || null, cleanupId: extra.cleanupId || null,
    createdAt: Date.now(), read: false,
  };
  db.notifications.push(n);
  if (db.notifications.length > 5000) db.notifications = db.notifications.slice(-4000);
}

/* ---------------- API ---------------- */
async function api(req, res, url, origin) {
  const send = (code, body) => json(res, code, body, origin);
  const method = req.method;

  if (method === "OPTIONS") return send(204, {});
  if (url.pathname === "/api/health") return send(200, { ok: true, mode: "shared", version: 1, updatedAt: db.updatedAt });

  if (url.pathname === "/api/state" && method === "GET") {
    const t = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
    const viewer = db.tokens[t] || null;
    return send(200, statePayload(viewer));
  }

  const inviteMatch = url.pathname.match(/^\/api\/invite\/([A-Za-z0-9_-]{6,64})$/);
  if (inviteMatch && method === "GET") {
    const post = db.posts.find((p) => p.shareToken && p.shareToken === inviteMatch[1]);
    if (!post) return send(404, { error: "This invite link is not valid any more." });
    if (post.hidden) return send(404, { error: "This report was removed after being reported." });
    const cleanup = db.cleanups.find((c) => c.postId === post.id && c.state !== "done");
    return send(200, { post: stripPost(post), cleanup: cleanup || null, serverTime: Date.now() });
  }

  if (url.pathname === "/api/me" && method === "GET") {
    const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
    const user = requireUser(token);
    return user ? send(200, { user: publicUser(user) }) : send(401, { error: "Not signed in" });
  }

  if (url.pathname === "/api/notifications" && method === "GET") {
    const t = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
    const viewer = db.tokens[t] || null;
    if (!viewer) return send(401, { error: "Please sign in again." });
    const mine = db.notifications.filter((n) => n.userId === viewer).slice(-60).reverse();
    return send(200, { notifications: mine, unread: mine.filter((n) => !n.read).length });
  }

  let body;
  try { body = await readBody(req); }
  catch (e) { return send(e.code || 400, { error: e.message }); }

  /* ---- auth ---- */
  if (url.pathname === "/api/signup" && method === "POST") {
    const username = String(body.username || "").trim();
    const password = String(body.password || "");
    const country = String(body.country || "").trim().slice(0, 60);
    const area = String(body.area || "").trim().slice(0, 60);
    if (!USERNAME_RE.test(username)) return send(400, { error: "Use 3–24 characters: letters, numbers, dot, dash or underscore." });
    const nameProblem = moderationError(username);
    if (nameProblem) return send(422, { error: nameProblem });
    if (password.length < 8) return send(400, { error: "Password must be at least 8 characters." });
    if (!country || area.length < 2) return send(400, { error: "Add your country and area." });
    const key = username.toLowerCase();
    if (db.users[key]) return send(409, { error: "That username is already taken — try another one." });
    const salt = crypto.randomBytes(16).toString("hex");
    db.users[key] = { key, username, salt, passHash: hashPassword(password, salt), country, area, createdAt: Date.now() };
    const token = crypto.randomBytes(24).toString("hex");
    db.tokens[token] = key;
    db.updatedAt = Date.now(); save();
    return send(201, { token, user: publicUser(db.users[key]) });
  }

  if (url.pathname === "/api/login" && method === "POST") {
    const key = String(body.username || "").trim().replace(/^@+/, "").toLowerCase();
    const user = db.users[key];
    if (!user) return send(401, { error: "No account with that username." });
    if (hashPassword(String(body.password || ""), user.salt) !== user.passHash) return send(401, { error: "Wrong password." });
    const token = crypto.randomBytes(24).toString("hex");
    db.tokens[token] = key;
    db.updatedAt = Date.now(); save();
    return send(200, { token, user: publicUser(user) });
  }

  /* ---- everything below needs a session ---- */
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "") || body.token;
  const me = requireUser(token);
  if (!me) return send(401, { error: "Please sign in again." });

  if (url.pathname === "/api/notifications/read" && method === "POST") {
    const ids = Array.isArray(body.ids) ? body.ids : null;
    db.notifications.forEach((n) => {
      if (n.userId !== me.key) return;
      if (!ids || ids.includes(n.id)) n.read = true;
    });
    db.updatedAt = Date.now(); save();
    return send(200, { ok: true });
  }

  if (url.pathname === "/api/logout" && method === "POST") {
    delete db.tokens[token]; save();
    return send(200, { ok: true });
  }

  if (url.pathname === "/api/rename" && method === "POST") {
    const name = String(body.username || "").trim();
    if (!USERNAME_RE.test(name)) return send(400, { error: "Use 3–24 characters: letters, numbers, dot, dash or underscore." });
    const renameProblem = moderationError(name);
    if (renameProblem) return send(422, { error: renameProblem });
    const newKey = name.toLowerCase();
    if (newKey !== me.key && db.users[newKey]) return send(409, { error: "That username is already taken — try another one." });
    const oldKey = me.key;
    me.username = name;
    // display names follow the account
    db.posts.forEach((p) => { if (p.authorId === oldKey) p.authorName = name; });
    db.cleanups.forEach((c) => {
      if (c.hostId === oldKey) c.hostName = name;
      (c.rsvps || []).forEach((r) => { if (r.userId === oldKey) r.name = name; });
    });
    if (newKey !== oldKey) {
      me.key = newKey;
      db.users[newKey] = me;
      delete db.users[oldKey];
      db.posts.forEach((p) => {
        if (p.authorId === oldKey) p.authorId = newKey;
        if (Array.isArray(p.support)) p.support = p.support.map((id) => (id === oldKey ? newKey : id));
      });
      db.cleanups.forEach((c) => {
        if (c.hostId === oldKey) c.hostId = newKey;
        (c.rsvps || []).forEach((r) => { if (r.userId === oldKey) r.userId = newKey; });
      });
      Object.keys(db.tokens).forEach((t) => { if (db.tokens[t] === oldKey) db.tokens[t] = newKey; });
    }
    db.updatedAt = Date.now(); save();
    return send(200, { user: publicUser(me) });
  }

  if (url.pathname === "/api/posts" && method === "POST") {
    const p = body.post || {};
    const note = String(p.note || "").trim().slice(0, 400);
    if (note.length < 8) return send(400, { error: "Describe what’s there in a few more words." });
    if (!p.photo || typeof p.photo !== "string") return send(400, { error: "A photo is required." });
    if (!/^data:image\/(jpeg|png|webp);base64,/.test(p.photo)) return send(400, { error: "That photo format isn’t supported." });
    if (p.photo.length > 3.5 * 1024 * 1024) return send(413, { error: "That photo is too large. Please take a smaller one." });
    const verdict = await moderateImage(p.photo);
    if (!verdict.safe) {
      return send(422, { error: verdict.reason || "That photo doesn’t look appropriate for a public map. Please choose a photo of the place itself." });
    }
    const visibility = p.visibility === "private" ? "private" : "public";
    const post = {
      id: p.id || "post_" + crypto.randomBytes(8).toString("hex"),
      authorId: me.key, authorName: me.username,
      country: String(p.country || "").slice(0, 60),
      area: String(p.area || "").slice(0, 60),
      lat: Number(p.lat), lng: Number(p.lng),
      photo: p.photo, note, title: String(p.title || note).slice(0, 90),
      category: String(p.category || "Other").slice(0, 40),
      status: "reported", support: [], createdAt: Date.now(),
      visibility,
      shareToken: visibility === "private" ? crypto.randomBytes(12).toString("base64url") : undefined,
    };
    if (!Number.isFinite(post.lat) || !Number.isFinite(post.lng)) return send(400, { error: "Missing area position." });
    db.posts.unshift(post);
    db.updatedAt = Date.now(); save();
    return send(201, { post: stripPost(post) });
  }

  const reportMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/report$/);
  if (reportMatch && method === "POST") {
    const post = db.posts.find((p) => p.id === decodeURIComponent(reportMatch[1]));
    if (!post) return send(404, { error: "Report not found." });
    if (post.authorId === me.key) return send(400, { error: "You can’t report your own report." });
    post.reports = post.reports || [];
    if (post.reports.some((r) => r.by === me.key)) return send(200, { ok: true, already: true });
    post.reports.push({ by: me.key, reason: String(body.reason || "inappropriate").slice(0, 120), at: Date.now() });
    if (post.reports.length >= 3 && !post.hidden) {
      post.hidden = true; post.hiddenAt = Date.now();
      notify(post.authorId, "hidden", "Your report was hidden after reports",
        "Several people flagged “" + post.title.slice(0, 40) + "…” as inappropriate. It is no longer public.",
        { postId: post.id });
    }
    db.updatedAt = Date.now(); save();
    return send(200, { ok: true, reportCount: post.reports.length, hidden: !!post.hidden });
  }

  const postMatch = url.pathname.match(/^\/api\/posts\/([^/]+)$/);
  if (postMatch && method === "PATCH") {
    const post = db.posts.find((p) => p.id === decodeURIComponent(postMatch[1]));
    if (!post) return send(404, { error: "Report not found." });
    const patch = body.patch || {};
    // support toggle: anyone signed in
    if (Array.isArray(patch.support)) post.support = patch.support.slice(0, 5000);
    if (patch.status) {
      if (post.authorId !== me.key) return send(403, { error: "Only the person who reported this place can confirm it." });
      if (!["reported", "cleaned", "verified"].includes(patch.status)) return send(400, { error: "Bad status." });
      post.status = patch.status;
      if (patch.status === "verified") post.verifiedAt = Date.now();
      if (patch.status === "verified" || patch.status === "reported") {
        const related = db.cleanups.filter((c) => c.postId === post.id);
        const targets = new Set();
        related.forEach((c) => {
          if (c.hostId && c.hostId !== me.key) targets.add(c.hostId);
          (c.rsvps || []).forEach((r) => { if (r.userId !== me.key) targets.add(r.userId); });
        });
        targets.forEach((userId) => notify(
          userId,
          patch.status === "verified" ? "verified" : "rejected",
          patch.status === "verified" ? "An area you cleaned is verified clean" : "A cleanup was marked as not finished",
          post.area + (patch.status === "verified" ? " turned green on the map. Thank you." : " still needs work — the reporter says it’s not clean yet."),
          { postId: post.id }
        ));
      }
    }
    db.updatedAt = Date.now(); save();
    return send(200, { post });
  }

  if (url.pathname === "/api/cleanups" && method === "POST") {
    const c = body.cleanup || {};
    const post = db.posts.find((p) => p.id === c.postId);
    if (!post) return send(404, { error: "Report not found." });
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(c.dateISO || ""))) return send(400, { error: "Pick a date." });
    if (String(c.meetNote || "").trim().length < 4) return send(400, { error: "Add a public meeting point." });
    if (db.cleanups.some((x) => x.postId === post.id && x.state !== "done")) return send(409, { error: "This report already has an upcoming cleanup." });
    const cleanup = {
      id: c.id || "cleanup_" + crypto.randomBytes(8).toString("hex"),
      postId: post.id, hostId: me.key, hostName: me.username,
      dateISO: c.dateISO, time: /^\d{2}:\d{2}$/.test(c.time || "") ? c.time : "09:00",
      meetNote: String(c.meetNote).trim().slice(0, 80),
      note: String(c.note || "").slice(0, 240),
      rsvps: [{ userId: me.key, name: me.username, at: Date.now() }],
      state: "scheduled", createdAt: Date.now(),
    };
    db.cleanups.push(cleanup);
    if (post.authorId !== me.key) {
      notify(post.authorId, "cleanup_hosted", "A cleanup was organised for your report",
        "@" + me.username + " will host a cleanup in " + post.area + " on " + cleanup.dateISO + ".",
        { postId: post.id, cleanupId: cleanup.id });
    }
    db.updatedAt = Date.now(); save();
    return send(201, { cleanup });
  }

  const clMatch = url.pathname.match(/^\/api\/cleanups\/([^/]+)$/);
  if (clMatch && method === "PATCH") {
    const cleanup = db.cleanups.find((c) => c.id === decodeURIComponent(clMatch[1]));
    if (!cleanup) return send(404, { error: "Cleanup not found." });
    const patch = body.patch || {};

    if (patch.rsvp === "join") {
      cleanup.rsvps = cleanup.rsvps || [];
      if (!cleanup.rsvps.some((r) => r.userId === me.key)) {
        cleanup.rsvps.push({ userId: me.key, name: me.username, at: Date.now() });
        if (cleanup.hostId !== me.key) {
          notify(cleanup.hostId, "rsvp", "@" + me.username + " joined your cleanup",
            "They’re coming to the cleanup in " + (db.posts.find((p) => p.id === cleanup.postId) || {}).area + ".",
            { postId: cleanup.postId, cleanupId: cleanup.id });
        }
      }
    } else if (patch.rsvp === "leave") {
      cleanup.rsvps = (cleanup.rsvps || []).filter((r) => r.userId !== me.key);
    }

    if (patch.state) {
      if (cleanup.hostId !== me.key) return send(403, { error: "Only the host can change this cleanup." });
      if (patch.state === "done") {
        cleanup.state = "done"; cleanup.doneAt = Date.now();
        const post = db.posts.find((p) => p.id === cleanup.postId);
        if (post && post.status !== "verified") post.status = "cleaned";
        if (post && post.authorId !== me.key) {
          notify(post.authorId, "awaiting_check", "A cleanup is waiting for your check",
            post.area + ": the host says it’s done. Confirm whether the area is really clean.",
            { postId: post.id, cleanupId: cleanup.id });
        }
      } else if (patch.state === "cancelled") {
        db.cleanups = db.cleanups.filter((c) => c.id !== cleanup.id);
        const post = db.posts.find((p) => p.id === cleanup.postId);
        if (post && post.status === "scheduled") post.status = "reported";
        db.updatedAt = Date.now(); save();
        return send(200, { removed: cleanup.id });
      }
    }
    db.updatedAt = Date.now(); save();
    return send(200, { cleanup });
  }

  return send(404, { error: "Unknown endpoint." });
}

/* ---------------- static ---------------- */
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".png": "image/png", ".svg": "image/svg+xml", ".json": "application/json", ".md": "text/markdown; charset=utf-8", ".ico": "image/x-icon", ".webmanifest": "application/manifest+json" };

function serveStatic(req, res, url) {
  let rel = decodeURIComponent(url.pathname);
  if (rel === "/" || rel === "") rel = "/index.html";
  if (rel === "/index.html") rel = "/index.html";
  const file = path.join(ROOT, path.normalize(rel).replace(/^(\.\.[/\\])+/, ""));
  if (!file.startsWith(ROOT)) { res.writeHead(403); return res.end("Forbidden"); }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404, { "Content-Type": "text/plain" }); return res.end("Not found"); }
    res.writeHead(200, { "Content-Type": MIME[path.extname(file).toLowerCase()] || "application/octet-stream", "Cache-Control": "no-cache" });
    res.end(buf);
  });
}

/* ---------------- server ---------------- */
load();
const server = http.createServer(async (req, res) => {
  const origin = req.headers.origin;
  const url = new URL(req.url, "http://" + (req.headers.host || "localhost"));
  if (url.pathname.startsWith("/api/")) {
    try { await api(req, res, url, origin); }
    catch (e) { console.error(e); if (!res.headersSent) json(res, 500, { error: "Server error" }, origin); }
    return;
  }
  serveStatic(req, res, url);
});
server.listen(PORT, () => {
  console.log("Green Earth running on http://localhost:" + PORT);
  console.log("Data file: " + DATA_FILE);
});
