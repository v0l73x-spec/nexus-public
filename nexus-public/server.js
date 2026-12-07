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

// COOP/COEP ヘッダー（Scramjet 2.x 稼働用）
app.use((req, res, next) => {
  const ua = req.headers["user-agent"] || "";
  const isSafari = /Safari/i.test(ua) && !/Chrome|Chromium|Edg|Firefox/i.test(ua);
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Embedder-Policy", isSafari ? "require-corp" : "credentialless");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  next();
});

function getClientIp(req) {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.trim()) {
    return fwd.split(",")[0].trim();
  }
  return req.socket?.remoteAddress || "";
}

// 毎回ログイン強制用：メモリのみに保存する一時認証トークン
// （ページを閉じたり再読み込みするとクライアント側トークンも消える設計）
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

// Scramjet 側の完全URL遷移を閲覧履歴として記録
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

    // ★ SHADOW BAN：通常のサーバー/通信エラーと見分けがつかない接続エラーを演出
    if (sess.shadowBanned) {
      // 実際に接続しに行って失敗したような自然な待ち時間（0.5秒〜2.3秒）
      const delayMs = 500 + Math.floor(Math.random() * 1800);
      await new Promise((r) => setTimeout(r, delayMs));
      if (socket.destroyed) return;

      // 1.0 = 100%エラー（もし「ごく稀に少しだけ繋がるが結局落ちる」にしたい場合は 0.92 等にする）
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
        // 残り10%は無言でソケット切断（回線途絶・タイムアウト風）
        socket.destroy();
        return;
      }
    }

    sess.activeWsCount++;
    accumulateTraffic(sess.userId, 0, 0, 1);

    socket.on("close", () => {
      sess.activeWsCount = Math.max(0, sess.activeWsCount - 1);
    });

    // 上りデータ計測 ＋ すでに接続中に S-BAN された場合も最長15秒以内に通信エラー風に切断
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

    // 下りデータ計測（socket.write を安全にラップしてバイト数カウント）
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
