import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import express from "express";
import { server as wisp } from "@mercuryworkshop/wisp-js/server";
import {
  initDatabase,
  registerUser,
  loginUser,
  addUserTraffic,
  insertBrowseLog,
  getUserShadowStatus,
  checkAndApplyAutoBan,
  listHelpArticles
} from "./db.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);

function resolvePackageStaticDir(pkgName, preferredSubpath = null) {
  if (preferredSubpath) {
    try {
      const mod = require(preferredSubpath);
      if (mod?.scramjetPath && fs.existsSync(mod.scramjetPath)) {
        return mod.scramjetPath;
      }
    } catch {}
  }
  try {
    return path.dirname(require.resolve(pkgName));
  } catch {
    const pkgJsonDir = path.dirname(require.resolve(`${pkgName}/package.json`));
    const distDir = path.join(pkgJsonDir, "dist");
    return fs.existsSync(distDir) ? distDir : pkgJsonDir;
  }
}

const scramjetDir = resolvePackageStaticDir("@mercuryworkshop/scramjet", "@mercuryworkshop/scramjet/path");
const controllerDir = resolvePackageStaticDir("@mercuryworkshop/scramjet-controller");
const utilsDir = resolvePackageStaticDir("@mercuryworkshop/scramjet-utils");
const libcurlDir = resolvePackageStaticDir("@mercuryworkshop/libcurl-transport");
const epoxyDir = resolvePackageStaticDir("@mercuryworkshop/epoxy-transport");

const app = express();
const server = http.createServer(app);
app.use(express.json({ limit: "2mb" }));

// =========================================================
// 画面A（ダミー）⇔ ログイン画面・画面B 切り替えゲート
// =========================================================
const decoyHtmlPath = path.join(__dirname, "public", "decoy.html");
const appHtmlPath = path.join(__dirname, "private", "app.html");

// 合言葉（環境変数 ENTRY_KEY で変更可能。未設定時は "proxy"）
const ENTRY_HASH = crypto
  .createHash("sha256")
  .update((process.env.ENTRY_KEY || "proxy").trim(), "utf8")
  .digest();

const GATE_COOKIE_NAME = "_site_pref"; // DevToolsで怪しまれにくい名前
const gateTokens = new Map(); // token -> expiresAt(ms)

setInterval(() => {
  const now = Date.now();
  for (const [t, exp] of gateTokens.entries()) {
    if (exp <= now) gateTokens.delete(t);
  }
}, 30000);

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) {
      try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
    }
  }
  return out;
}

function isEntryMatch(input) {
  if (typeof input !== "string") return false;
  const inputHash = crypto.createHash("sha256").update(input.trim(), "utf8").digest();
  return crypto.timingSafeEqual(inputHash, ENTRY_HASH);
}

function applyCrossOriginHeaders(req, res) {
  const ua = req.headers["user-agent"] || "";
  const isSafari = /Safari/i.test(ua) && !/Chrome|Chromium|Edg|Firefox/i.test(ua);
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Embedder-Policy", isSafari ? "require-corp" : "credentialless");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
}

// COOP/COEP ヘッダー（画面A以外で適用し、画面AのHTML編集自由度を保つ）
app.use((req, res, next) => {
  if (req.path !== "/" && req.path !== "/index.html" && req.path !== "/decoy.html") {
    applyCrossOriginHeaders(req, res);
  }
  next();
});

// ルートアクセス制御（必ず express.static より前に配置）
app.get(["/", "/index.html", "/decoy.html"], (req, res) => {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
  res.setHeader("Pragma", "no-cache");

  const queryToken = typeof req.query._k === "string" ? req.query._k : "";
  const cookies = parseCookies(req);
  const gateToken = queryToken || cookies[GATE_COOKIE_NAME] || "";
  const expiresAt = gateToken ? gateTokens.get(gateToken) : null;

  if (expiresAt && expiresAt > Date.now()) {
    // ワンタイム消費：1回読み込んだらトークンを即破棄
    gateTokens.delete(gateToken);
    res.setHeader("Set-Cookie", `${GATE_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax`);
    if (!fs.existsSync(appHtmlPath)) {
      console.error("[ERROR] ファイルが見つかりません:", appHtmlPath);
      return res.status(404).send("Not Found");
    }
    applyCrossOriginHeaders(req, res);
    return res.sendFile(appHtmlPath);
  }

  return res.sendFile(decoyHtmlPath);
});

// 画面Aの検索兼ゲートAPI
app.post("/api/search", (req, res) => {
  const q = typeof req.body?.q === "string" ? req.body.q : "";
  if (isEntryMatch(q)) {
    const token = crypto.randomBytes(24).toString("hex");
    gateTokens.set(token, Date.now() + 30000); // 30秒間有効
    return res.json({ found: true, next: `/?_k=${token}`, items: [] });
  }

  return res.json({
    found: false,
    query: q.slice(0, 100),
    items: []
  });
});

  // 何を入力しても画面Bには一切影響を与えず、ダミー検索結果を返すのみ
  return res.json({
    found: false,
    refresh: false,
    query: q.slice(0, 100),
    items: []
  });
});

function getClientIp(req) {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.trim()) {
    return fwd.split(",")[0].trim();
  }
  return req.socket?.remoteAddress || "";
}

// 毎回ログイン強制用：メモリのみに保存する一時認証トークン
const activeSessions = new Map();
const pendingTraffic = new Map();
const recentHostDedup = new Map();

function accumulateTraffic(userId, up, down, conns) {
  const cur = pendingTraffic.get(userId) || { up: 0, down: 0, conns: 0 };
  cur.up += up;
  cur.down += down;
  cur.conns += conns;
  pendingTraffic.set(userId, cur);
}

setInterval(async () => {
  if (pendingTraffic.size === 0) return;
  const batch = Array.from(pendingTraffic.entries());
  pendingTraffic.clear();
  for (const [userId, stats] of batch) {
    try {
      await addUserTraffic(userId, stats.up, stats.down, stats.conns);
      const banned = await checkAndApplyAutoBan(userId);
      if (banned) {
        for (const sess of activeSessions.values()) {
          if (sess.userId === userId) sess.shadowBanned = true;
        }
      }
    } catch (err) {
      console.error("Traffic flush error:", err.message);
    }
  }
}, 5000);

async function refreshSessionBanState(sess) {
  const now = Date.now();
  if (now - sess.lastBanSync < 15000) return;
  sess.lastBanSync = now;
  try {
    sess.shadowBanned = await getUserShadowStatus(sess.userId);
  } catch {}
}

function trySniffWispConnectHosts(chunk) {
  const hosts = [];
  let offset = 0;
  while (offset + 6 <= chunk.length) {
    const b0 = chunk[offset];
    const b1 = chunk[offset + 1];
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let payloadLen = b1 & 0x7f;
    let pos = offset + 2;

    if (payloadLen === 126) {
      if (pos + 2 > chunk.length) break;
      payloadLen = chunk.readUInt16BE(pos);
      pos += 2;
    } else if (payloadLen === 127) {
      break;
    }

    let maskKey = null;
    if (masked) {
      if (pos + 4 > chunk.length) break;
      maskKey = chunk.subarray(pos, pos + 4);
      pos += 4;
    }

    if (pos + payloadLen > chunk.length) break;

    if (opcode === 0x02 && payloadLen >= 9 && masked) {
      const pType = chunk[pos] ^ maskKey[0];
      if (pType === 0x01) {
        const len = Math.min(payloadLen, 260);
        const decoded = Buffer.allocUnsafe(len);
        for (let i = 0; i < len; i++) {
          decoded[i] = chunk[pos + i] ^ maskKey[i & 3];
        }
        const port = decoded.readUInt16LE(6);
        const host = decoded.subarray(8, len).toString("utf8").trim();
        if (host && /^[a-zA-Z0-9.-]+$/.test(host) && host.includes(".")) {
          hosts.push(`${host}:${port}`);
        }
      }
    }
    offset = pos + payloadLen;
  }
  return hosts;
}

// =========================================================
// 認証 API（登録・ログイン）
// =========================================================
app.post("/api/auth/register", async (req, res) => {
  try {
    const { username, password, deviceId, fingerprintHash } = req.body || {};
    if (!username || typeof username !== "string" || username.trim().length < 3 || username.trim().length > 24) {
      return res.status(400).json({ error: "ユーザーネームは3〜24文字で入力してください。" });
    }
    if (!/^[a-zA-Z0-9_\-]+$/.test(username.trim())) {
      return res.status(400).json({ error: "ユーザーネームは半角英数字・アンダースコア・ハイフンのみ使用できます。" });
    }
    if (!password || typeof password !== "string" || password.length < 6 || password.length > 100) {
      return res.status(400).json({ error: "パスワードは6文字以上で入力してください。" });
    }

    const user = await registerUser({
      username: username.trim(),
      password,
      ip: getClientIp(req),
      deviceId: String(deviceId || "").slice(0, 80),
      fingerprintHash: String(fingerprintHash || "").slice(0, 80)
    });

    const token = crypto.randomBytes(24).toString("hex");
    activeSessions.set(token, {
      userId: user.id,
      username: user.username,
      shadowBanned: Boolean(user.shadow_banned),
      lastBanSync: Date.now(),
      activeWsCount: 0
    });

    res.json({ token, username: user.username });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const { username, password, deviceId, fingerprintHash } = req.body || {};
    if (!username || !password) {
      return res.status(400).json({ error: "ユーザーネームとパスワードを入力してください。" });
    }

    const user = await loginUser({
      username,
      password,
      ip: getClientIp(req),
      deviceId: String(deviceId || "").slice(0, 80),
      fingerprintHash: String(fingerprintHash || "").slice(0, 80)
    });

    const token = crypto.randomBytes(24).toString("hex");
    activeSessions.set(token, {
      userId: user.id,
      username: user.username,
      shadowBanned: Boolean(user.shadow_banned),
      lastBanSync: Date.now(),
      activeWsCount: 0
    });

    res.json({ token, username: user.username });
  } catch (err) {
    res.status(401).json({ error: err.message });
  }
});

app.post("/api/auth/logout", (req, res) => {
  const token = req.headers["x-auth-token"];
  if (token) activeSessions.delete(token);
  res.json({ ok: true });
});

app.post("/api/log-nav", async (req, res) => {
  const token = req.headers["x-auth-token"];
  const sess = token ? activeSessions.get(token) : null;
  if (!sess) return res.status(401).end();

  const { url } = req.body || {};
  if (typeof url === "string" && /^https?:\/\//i.test(url)) {
    try {
      const host = new URL(url).host;
      await insertBrowseLog({
        userId: sess.userId,
        username: sess.username,
        source: "nav",
        targetHost: host,
        targetUrl: url
      });
    } catch {}
  }
  res.json({ ok: true });
});

app.get("/api/help-articles", async (_req, res) => {
  try {
    res.json({ articles: await listHelpArticles() });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/_stay", (_req, res) => {
  res.type("html").send("<!doctype html><html><body><script>try{if(window.opener)window.close();}catch(e){}</script></body></html>");
});

app.use("/scram/", express.static(scramjetDir));
app.use("/controller/", express.static(controllerDir));
app.use("/utils/", express.static(utilsDir));
app.use("/libcurl/", express.static(libcurlDir));
app.use("/epoxy/", express.static(epoxyDir));
app.use(express.static(path.join(__dirname, "public")));

// =========================================================
// Wisp WebSocket ゲート
// =========================================================
server.on("upgrade", async (req, socket, head) => {
  try {
    const parsedUrl = new URL(req.url ?? "/", "http://localhost");
    if (parsedUrl.pathname !== "/wisp/") {
      socket.destroy();
      return;
    }

    const token = parsedUrl.searchParams.get("token") || "";
    const sess = activeSessions.get(token);
    if (!sess) {
      socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
      socket.destroy();
      return;
    }

    await refreshSessionBanState(sess);
    if (socket.destroyed) return;

    if (sess.shadowBanned) {
      const delayMs = 500 + Math.floor(Math.random() * 1800);
      await new Promise((r) => setTimeout(r, delayMs));
      if (socket.destroyed) return;

      const FAIL_RATE = 1.0;
      if (Math.random() < FAIL_RATE) {
        const roll = Math.random();
        if (roll < 0.40) {
          socket.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n502 Bad Gateway");
        } else if (roll < 0.75) {
          socket.write("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n503 Service Unavailable");
        } else if (roll < 0.90) {
          socket.write("HTTP/1.1 504 Gateway Timeout\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n504 Gateway Timeout");
        }
        socket.destroy();
        return;
      }
    }

    sess.activeWsCount++;
    accumulateTraffic(sess.userId, 0, 0, 1);

    socket.on("close", () => {
      sess.activeWsCount = Math.max(0, sess.activeWsCount - 1);
    });

    socket.on("data", (chunk) => {
      accumulateTraffic(sess.userId, chunk.length, 0, 0);
      refreshSessionBanState(sess).then(() => {
        if (sess.shadowBanned && !socket.destroyed) {
          setTimeout(() => {
            if (!socket.destroyed) socket.destroy();
          }, 400 + Math.floor(Math.random() * 1000));
        }
      }).catch(() => {});
    });

    const origWrite = socket.write.bind(socket);
    socket.write = function (chunk, encoding, cb) {
      if (chunk) {
        const len = Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(String(chunk), typeof encoding === "string" ? encoding : "utf8");
        accumulateTraffic(sess.userId, 0, len, 0);
      }
      return origWrite(chunk, encoding, cb);
    };

    req.url = "/wisp/";
    wisp.routeRequest(req, socket, head);
  } catch {
    if (!socket.destroyed) socket.destroy();
  }
});

const PORT = Number(process.env.PORT || 3000);
initDatabase()
  .then(() => {
    server.listen(PORT, "0.0.0.0", () => {
      console.log(`NEXUS PUBLIC EDITION listening on http://localhost:${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Failed to initialize Neon database:", err);
    process.exit(1);
  });
