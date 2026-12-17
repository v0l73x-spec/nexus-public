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
  updateBrowseLogTitle,
  getUserBrowseHistory,
  getUserBookmarks,
  addUserBookmark,
  deleteUserBookmark,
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
// 画面A（ダミー）と 画面B（ログイン〜本体）のゲート制御
// =========================================================
const decoyHtmlPath = path.join(__dirname, "public", "decoy.html");
const appHtmlPath = path.join(__dirname, "private", "app.html");

const GATE_COOKIE_NAME = "nx_gate";
const gateTokens = new Map(); // token -> expiresAt
const ENTRY_HASH = crypto
  .createHash("sha256")
  .update(process.env.ENTRY_KEYWORD || "proxy")
  .digest();

function isEntryMatch(raw) {
  if (typeof raw !== "string") return false;
  const normalized = raw.trim().toLowerCase();
  if (!normalized) return false;
  const h = crypto.createHash("sha256").update(normalized).digest();
  return crypto.timingSafeEqual(h, ENTRY_HASH);
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      out[k] = decodeURIComponent(v);
    }
  }
  return out;
}

// 期限切れのワンタイムゲートトークンを定期掃除
setInterval(() => {
  const now = Date.now();
  for (const [k, exp] of gateTokens.entries()) {
    if (exp <= now) gateTokens.delete(k);
  }
}, 60000);

function applyCrossOriginHeaders(req, res) {
  const ua = req.headers["user-agent"] || "";
  const isSafari = /Safari/i.test(ua) && !/Chrome|Chromium|Edg|Firefox/i.test(ua);
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Embedder-Policy", isSafari ? "require-corp" : "credentialless");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
}

// 画面A以外のルートには Scramjet 2.x 稼働用の COOP/COEP ヘッダーを付与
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

function getClientIp(req) {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.trim()) {
    return fwd.split(",")[0].trim();
  }
  return req.socket?.remoteAddress || "";
}

// 毎回ログイン強制用：メモリのみに保存する一時認証トークン
const activeSessions = new Map(); // token -> { userId, username, shadowBanned, lastBanSync, activeWsCount }
const pendingTraffic = new Map(); // userId -> { up, down, conns }
const recentHostDedup = new Map(); // `${userId}:${host}` -> timestamp

function accumulateTraffic(userId, up, down, conns) {
  const cur = pendingTraffic.get(userId) || { up: 0, down: 0, conns: 0 };
  cur.up += up;
  cur.down += down;
  cur.conns += conns;
  pendingTraffic.set(userId, cur);
}

// 5秒ごとに通信量を Neon PostgreSQL へバッチ反映＆自動BAN判定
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

// 15秒ごとに管理画面から行われた Shadow Ban 変更を同期
async function refreshSessionBanState(sess) {
  const now = Date.now();
  if (now - sess.lastBanSync < 15000) return;
  sess.lastBanSync = now;
  try {
    sess.shadowBanned = await getUserShadowStatus(sess.userId);
  } catch {}
}

// WebSocket のマスク解除して Wisp CONNECT(0x01) 先ホストを非破壊スニッフィング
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

// Scramjet 側の完全URL遷移およびサイトタイトルを閲覧履歴として記録
app.post("/api/log-nav", async (req, res) => {
  const token = req.headers["x-auth-token"];
  const sess = token ? activeSessions.get(token) : null;
  if (!sess) return res.status(401).end();

  const { url, title, updateTitleOnly } = req.body || {};
  if (typeof url === "string" && /^https?:\/\//i.test(url)) {
    try {
      const host = new URL(url).host;
      const cleanTitle = typeof title === "string" ? title.trim().slice(0, 200) : "";
      if (updateTitleOnly) {
        if (cleanTitle) {
          await updateBrowseLogTitle({
            userId: sess.userId,
            targetUrl: url,
            targetTitle: cleanTitle
          });
        }
      } else {
        await insertBrowseLog({
          userId: sess.userId,
          username: sess.username,
          source: "nav",
          targetHost: host,
          targetUrl: url,
          targetTitle: cleanTitle
        });
      }
    } catch {}
  }
  res.json({ ok: true });
});

// ログイン中ユーザー自身の閲覧履歴を取得（アカウント同期）
app.get("/api/history", async (req, res) => {
  const token = req.headers["x-auth-token"];
  const sess = token ? activeSessions.get(token) : null;
  if (!sess) return res.status(401).json({ error: "Unauthorized" });

  try {
    const history = await getUserBrowseHistory(sess.userId, 100);
    res.json({ history });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ログイン中ユーザー自身のブックマーク取得・追加・削除（アカウント同期）
app.get("/api/bookmarks", async (req, res) => {
  const token = req.headers["x-auth-token"];
  const sess = token ? activeSessions.get(token) : null;
  if (!sess) return res.status(401).json({ error: "Unauthorized" });

  try {
    const bookmarks = await getUserBookmarks(sess.userId);
    res.json({ bookmarks });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/bookmarks", async (req, res) => {
  const token = req.headers["x-auth-token"];
  const sess = token ? activeSessions.get(token) : null;
  if (!sess) return res.status(401).json({ error: "Unauthorized" });

  const { name, url } = req.body || {};
  if (typeof url !== "string" || !/^https?:\/\//i.test(url.trim())) {
    return res.status(400).json({ error: "有効なURLを指定してください。" });
  }

  try {
    const bookmark = await addUserBookmark(sess.userId, name, url);
    const bookmarks = await getUserBookmarks(sess.userId);
    res.json({ bookmark, bookmarks });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete("/api/bookmarks/:id", async (req, res) => {
  const token = req.headers["x-auth-token"];
  const sess = token ? activeSessions.get(token) : null;
  if (!sess) return res.status(401).json({ error: "Unauthorized" });

  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(400).json({ error: "Invalid bookmark id" });
  }

  try {
    await deleteUserBookmark(sess.userId, id);
    const bookmarks = await getUserBookmarks(sess.userId);
    res.json({ ok: true, bookmarks });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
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
// Wisp WebSocket ゲート（認証＋通信量計測＋履歴記録＋ShadowBan制限）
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

    // SHADOW BAN：通常のサーバー/通信エラーと見分けがつかない接続エラーを演出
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
