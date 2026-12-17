import crypto from "node:crypto";
import pg from "pg";

const { Pool } = pg;

let pool = null;

function createCleanDatabaseConfig() {
  const raw = (process.env.DATABASE_URL || "").trim();
  if (!raw) {
    throw new Error("環境変数 DATABASE_URL が設定されていません。Neon の接続URLを設定してください。");
  }
  const u = new URL(raw);
  // pg v8 との sslmode 警告を避けつつ確実に TLS 接続する
  u.searchParams.delete("sslmode");
  const isLocal = u.hostname === "localhost" || u.hostname === "127.0.0.1";
  return {
    connectionString: u.toString(),
    ssl: isLocal ? false : { rejectUnauthorized: false },
    max: 10,
    idleTimeoutMillis: 30000
  };
}

export function getPool() {
  if (!pool) {
    pool = new Pool(createCleanDatabaseConfig());
  }
  return pool;
}

export async function initDatabase() {
  const p = getPool();
  await p.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      terms_version TEXT NOT NULL DEFAULT 'v1.0',
      terms_accepted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      signup_ip TEXT NOT NULL DEFAULT '',
      last_ip TEXT NOT NULL DEFAULT '',
      device_id TEXT NOT NULL DEFAULT '',
      fingerprint_hash TEXT NOT NULL DEFAULT '',
      shadow_banned BOOLEAN NOT NULL DEFAULT FALSE,
      ban_reason TEXT NOT NULL DEFAULT '',
      bytes_up BIGINT NOT NULL DEFAULT 0,
      bytes_down BIGINT NOT NULL DEFAULT 0,
      wisp_connections BIGINT NOT NULL DEFAULT 0,
      bookmarks_initialized BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await p.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS bookmarks_initialized BOOLEAN NOT NULL DEFAULT FALSE;`);

  await p.query(`
    CREATE TABLE IF NOT EXISTS browse_logs (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      username TEXT NOT NULL,
      source TEXT NOT NULL DEFAULT 'wisp',
      target_host TEXT NOT NULL,
      target_url TEXT NOT NULL DEFAULT '',
      target_title TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await p.query(`ALTER TABLE browse_logs ADD COLUMN IF NOT EXISTS target_title TEXT NOT NULL DEFAULT '';`);

  await p.query(`CREATE INDEX IF NOT EXISTS idx_browse_logs_user_time ON browse_logs (user_id, created_at DESC);`);
  await p.query(`CREATE INDEX IF NOT EXISTS idx_users_device_fp ON users (device_id, fingerprint_hash);`);

  await p.query(`
    CREATE TABLE IF NOT EXISTS user_bookmarks (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      url TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await p.query(`CREATE INDEX IF NOT EXISTS idx_user_bookmarks_user ON user_bookmarks (user_id, id ASC);`);

  await p.query(`
    CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
  `);

  // 自動ShadowBanしきい値の初期値（例: 1時間あたり 250MB 超過で自動ShadowBan、0なら無効）
  await p.query(`
    INSERT INTO app_settings (key, value)
    VALUES ('auto_ban_mb', '0')
    ON CONFLICT (key) DO NOTHING;
  `);

  await p.query(`
    CREATE TABLE IF NOT EXISTS help_articles (
      id SERIAL PRIMARY KEY,
      tag TEXT NOT NULL DEFAULT 'GUIDE',
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      tip_text TEXT NOT NULL DEFAULT '',
      warn_text TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

// =========================================================
// 【実験用】AES-256-GCM による可逆暗号化（本番のパスワード保存には非推奨）
// ※呼び出し元との互換性のため関数名は hashPassword / verifyPassword を維持
// =========================================================
const AES_ALGO = "aes-256-gcm";

function getAesKey() {
  const raw = (process.env.PASSWORD_AES_KEY || "").trim();
  if (!raw) {
    throw new Error("環境変数 PASSWORD_AES_KEY が設定されていません。暗号化用の秘密鍵を設定してください。");
  }
  // 64文字の16進数(32バイト)ならそのまま鍵として使用し、それ以外はSHA-256で32バイト鍵を生成
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    return Buffer.from(raw, "hex");
  }
  return crypto.createHash("sha256").update(raw, "utf8").digest();
}

export function hashPassword(plain) {
  const key = getAesKey();
  const iv = crypto.randomBytes(12); // AES-GCM 推奨の12バイトIV
  const cipher = crypto.createCipheriv(AES_ALGO, key, iv);
  const encrypted = Buffer.concat([
    cipher.update(String(plain), "utf8"),
    cipher.final()
  ]);
  const authTag = cipher.getAuthTag();
  return `aes256gcm:${iv.toString("hex")}:${authTag.toString("hex")}:${encrypted.toString("hex")}`;
}

export function verifyPassword(plain, stored) {
  const parts = String(stored || "").split(":");
  if (parts.length !== 4 || parts[0] !== "aes256gcm") return false;
  const [, ivHex, tagHex, encHex] = parts;
  try {
    const key = getAesKey();
    const iv = Buffer.from(ivHex, "hex");
    const authTag = Buffer.from(tagHex, "hex");
    const encrypted = Buffer.from(encHex, "hex");

    if (iv.length !== 12 || authTag.length !== 16) return false;

    const decipher = crypto.createDecipheriv(AES_ALGO, key, iv);
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([
      decipher.update(encrypted),
      decipher.final()
    ]);

    const inputBuf = Buffer.from(String(plain), "utf8");
    if (decrypted.length !== inputBuf.length) return false;
    return crypto.timingSafeEqual(decrypted, inputBuf);
  } catch {
    return false;
  }
}

// =========================================================
// ユーザー登録（サブ垢制限・ShadowBan自動継承・規約同意記録）
// =========================================================
export async function registerUser({
  username,
  password,
  ip,
  deviceId,
  fingerprintHash
}) {
  const p = getPool();
  const cleanName = username.trim();

  // 既存ユーザー名チェック
  const exists = await p.query("SELECT id FROM users WHERE LOWER(username) = LOWER($1)", [cleanName]);
  if (exists.rowCount > 0) {
    throw new Error("そのユーザーネームは既に使用されています。");
  }

  // サブアカウント作成上限チェック（誤検知防止のため device_id のみで判定）
  if (deviceId) {
    const devCountRes = await p.query(
      `SELECT COUNT(*)::int AS cnt FROM users WHERE device_id != '' AND device_id = $1`,
      [deviceId]
    );
    if (devCountRes.rows[0].cnt >= 2) {
      throw new Error("同一端末からの新規アカウント作成上限に達しています。既存のアカウントをご利用ください。");
    }
  }

  // もし同一端末IDにすでに Shadow Ban 者がいれば自動で継承させる
  let inheritBan = false;
  let inheritReason = "";
  if (deviceId) {
    const banCheck = await p.query(
      `SELECT username FROM users
       WHERE shadow_banned = TRUE
         AND device_id != '' AND device_id = $1
       LIMIT 1`,
      [deviceId]
    );
    if (banCheck.rowCount > 0) {
      inheritBan = true;
      inheritReason = `自動継承 (元アカウント: ${banCheck.rows[0].username})`;
    }
  }

  const pwHash = hashPassword(password);
  const res = await p.query(
    `INSERT INTO users (username, password_hash, signup_ip, last_ip, device_id, fingerprint_hash, shadow_banned, ban_reason)
     VALUES ($1, $2, $3, $3, $4, $5, $6, $7)
     RETURNING id, username, shadow_banned`,
    [cleanName, pwHash, ip || "", deviceId || "", fingerprintHash || "", inheritBan, inheritReason]
  );

  return res.rows[0];
}

// =========================================================
// ログイン検証（ShadowBan端末でのログイン時は裏で自動BAN連携）
// =========================================================
export async function loginUser({ username, password, ip, deviceId, fingerprintHash }) {
  const p = getPool();
  const res = await p.query(
    `SELECT id, username, password_hash, shadow_banned, ban_reason
     FROM users
     WHERE LOWER(username) = LOWER($1)
     LIMIT 1`,
    [username.trim()]
  );

  if (res.rowCount === 0) {
    throw new Error("ユーザーネームまたはパスワードが正しくありません。");
  }

  const user = res.rows[0];
  if (!verifyPassword(password, user.password_hash)) {
    throw new Error("ユーザーネームまたはパスワードが正しくありません。");
  }

  // ログイン時にも、同じ端末にBAN者がいれば裏で連動ShadowBan
  let isBanned = user.shadow_banned;
  let reason = user.ban_reason;
  if (!isBanned && deviceId) {
    const banCheck = await p.query(
      `SELECT username FROM users
       WHERE shadow_banned = TRUE AND id != $1
         AND device_id != '' AND device_id = $2
       LIMIT 1`,
      [user.id, deviceId]
    );
    if (banCheck.rowCount > 0) {
      isBanned = true;
      reason = `端末連動BAN (${banCheck.rows[0].username})`;
    }
  }

  await p.query(
    `UPDATE users
     SET last_seen_at = NOW(),
         last_ip = COALESCE(NULLIF($2, ''), last_ip),
         device_id = COALESCE(NULLIF($3, ''), device_id),
         fingerprint_hash = COALESCE(NULLIF($4, ''), fingerprint_hash),
         shadow_banned = $5,
         ban_reason = $6
     WHERE id = $1`,
    [user.id, ip || "", deviceId || "", fingerprintHash || "", isBanned, reason]
  );

  return { id: user.id, username: user.username, shadow_banned: isBanned };
}

export async function addUserTraffic(userId, bytesUp, bytesDown, connections) {
  const p = getPool();
  await p.query(
    `UPDATE users
     SET bytes_up = bytes_up + $2,
         bytes_down = bytes_down + $3,
         wisp_connections = wisp_connections + $4,
         last_seen_at = NOW()
     WHERE id = $1`,
    [userId, bytesUp, bytesDown, connections]
  );
}

export async function insertBrowseLog({ userId, username, source, targetHost, targetUrl, targetTitle = "" }) {
  const p = getPool();
  await p.query(
    `INSERT INTO browse_logs (user_id, username, source, target_host, target_url, target_title)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [
      userId,
      username,
      source,
      targetHost.slice(0, 255),
      (targetUrl || "").slice(0, 1200),
      (targetTitle || "").trim().slice(0, 200)
    ]
  );
}

export async function updateBrowseLogTitle({ userId, targetUrl, targetTitle }) {
  const cleanTitle = (targetTitle || "").trim().slice(0, 200);
  if (!cleanTitle || !targetUrl) return;
  const p = getPool();
  await p.query(
    `UPDATE browse_logs
     SET target_title = $3
     WHERE id = (
       SELECT id FROM browse_logs
       WHERE user_id = $1 AND source = 'nav' AND target_url = $2
       ORDER BY created_at DESC, id DESC
       LIMIT 1
     )`,
    [userId, targetUrl.slice(0, 1200), cleanTitle]
  );
}

export async function getUserBrowseHistory(userId, limit = 100) {
  const p = getPool();
  const res = await p.query(
    `SELECT id, target_host, target_url, target_title, created_at
     FROM browse_logs
     WHERE user_id = $1 AND source = 'nav' AND target_url != ''
     ORDER BY created_at DESC, id DESC
     LIMIT $2`,
    [userId, limit]
  );
  return res.rows;
}

const DEFAULT_USER_BOOKMARKS = [
  { name: "Google", url: "https://www.google.com/" },
  { name: "Wikipedia", url: "https://ja.wikipedia.org/wiki/メインページ" },
  { name: "Hacker News", url: "https://news.ycombinator.com/" },
  { name: "Qiita", url: "https://qiita.com/" }
];

export async function getUserBookmarks(userId) {
  const p = getPool();
  const uRes = await p.query(`SELECT bookmarks_initialized FROM users WHERE id = $1`, [userId]);
  if (uRes.rowCount > 0 && !uRes.rows[0].bookmarks_initialized) {
    const existing = await p.query(`SELECT COUNT(*)::int AS cnt FROM user_bookmarks WHERE user_id = $1`, [userId]);
    if (existing.rows[0].cnt === 0) {
      for (const bm of DEFAULT_USER_BOOKMARKS) {
        await p.query(
          `INSERT INTO user_bookmarks (user_id, name, url) VALUES ($1, $2, $3)`,
          [userId, bm.name, bm.url]
        );
      }
    }
    await p.query(`UPDATE users SET bookmarks_initialized = TRUE WHERE id = $1`, [userId]);
  }
  const res = await p.query(
    `SELECT id, name, url FROM user_bookmarks WHERE user_id = $1 ORDER BY id ASC`,
    [userId]
  );
  return res.rows;
}

export async function addUserBookmark(userId, name, url) {
  const p = getPool();
  const cleanUrl = (url || "").trim().slice(0, 1200);
  const cleanName = (name || "").trim().slice(0, 100) || cleanUrl.slice(0, 40);
  await p.query(`UPDATE users SET bookmarks_initialized = TRUE WHERE id = $1`, [userId]);

  const dup = await p.query(
    `SELECT id, name, url FROM user_bookmarks WHERE user_id = $1 AND url = $2 LIMIT 1`,
    [userId, cleanUrl]
  );
  if (dup.rowCount > 0) return dup.rows[0];

  const res = await p.query(
    `INSERT INTO user_bookmarks (user_id, name, url) VALUES ($1, $2, $3) RETURNING id, name, url`,
    [userId, cleanName, cleanUrl]
  );
  return res.rows[0];
}

export async function deleteUserBookmark(userId, bookmarkId) {
  const p = getPool();
  await p.query(`UPDATE users SET bookmarks_initialized = TRUE WHERE id = $1`, [userId]);
  await p.query(`DELETE FROM user_bookmarks WHERE id = $1 AND user_id = $2`, [bookmarkId, userId]);
}

export async function getUserShadowStatus(userId) {
  const p = getPool();
  const res = await p.query("SELECT shadow_banned FROM users WHERE id = $1", [userId]);
  return res.rowCount > 0 ? res.rows[0].shadow_banned : true;
}

export async function getAutoBanSettingMb() {
  const p = getPool();
  const res = await p.query("SELECT value FROM app_settings WHERE key = 'auto_ban_mb'");
  return res.rowCount > 0 ? Number(res.rows[0].value) || 0 : 0;
}

export async function checkAndApplyAutoBan(userId) {
  const limitMb = await getAutoBanSettingMb();
  if (limitMb <= 0) return false;
  const p = getPool();
  const res = await p.query(
    `SELECT bytes_up + bytes_down AS total_bytes, shadow_banned FROM users WHERE id = $1`,
    [userId]
  );
  if (res.rowCount === 0) return false;
  const row = res.rows[0];
  if (!row.shadow_banned && Number(row.total_bytes) >= limitMb * 1024 * 1024) {
    await p.query(
      `UPDATE users SET shadow_banned = TRUE, ban_reason = $2 WHERE id = $1`,
      [userId, `自動制限 (${limitMb}MB超過)`]
    );
    return true;
  }
  return row.shadow_banned;
}

// =========================================================
// 管理者画面用クエリ群
// =========================================================
export async function adminListUsers() {
  const p = getPool();
  const res = await p.query(`
    SELECT id, username, terms_version, terms_accepted_at, signup_ip, last_ip,
           device_id, fingerprint_hash, shadow_banned, ban_reason,
           bytes_up, bytes_down, wisp_connections, created_at, last_seen_at
    FROM users
    ORDER BY last_seen_at DESC
  `);
  return res.rows;
}

export async function adminGetUserLogs(userId, limit = 150) {
  const p = getPool();
  const res = await p.query(
    `SELECT id, source, target_host, target_url, created_at
     FROM browse_logs
     WHERE user_id = $1
     ORDER BY created_at DESC
     LIMIT $2`,
    [userId, limit]
  );
  return res.rows;
}

export async function adminSetShadowBan(userId, banned, reason = "", cascadeSameDevice = false) {
  const p = getPool();
  await p.query(
    `UPDATE users SET shadow_banned = $2, ban_reason = $3 WHERE id = $1`,
    [userId, banned, banned ? (reason || "管理者による制限") : ""]
  );
  if (banned && cascadeSameDevice) {
    const target = await p.query(`SELECT device_id, fingerprint_hash, last_ip FROM users WHERE id = $1`, [userId]);
    if (target.rowCount > 0) {
      const { device_id, fingerprint_hash } = target.rows[0];
      if (device_id || fingerprint_hash) {
        await p.query(
          `UPDATE users SET shadow_banned = TRUE, ban_reason = $3
           WHERE id != $4
             AND ((device_id != '' AND device_id = $1) OR (fingerprint_hash != '' AND fingerprint_hash = $2))`,
          [device_id || "", fingerprint_hash || "", "サブ垢連動制限", userId]
        );
      }
    }
  }
}

export async function adminResetUserPassword(userId, newTempPassword) {
  const p = getPool();
  const hash = hashPassword(newTempPassword);
  await p.query(`UPDATE users SET password_hash = $2 WHERE id = $1`, [userId, hash]);
}

export async function adminDeleteUser(userId) {
  const p = getPool();
  await p.query(`DELETE FROM users WHERE id = $1`, [userId]);
}

export async function adminSetAutoBanMb(mb) {
  const p = getPool();
  await p.query(
    `INSERT INTO app_settings (key, value) VALUES ('auto_ban_mb', $1)
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
    [String(Math.max(0, Math.floor(mb)))]
  );
}

export async function listHelpArticles() {
  const p = getPool();
  const res = await p.query(`
    SELECT id, tag, title, body, tip_text, warn_text, created_at, updated_at
    FROM help_articles
    ORDER BY id DESC
  `);
  return res.rows;
}

export async function adminCreateHelpArticle({ tag, title, body, tipText, warnText }) {
  const p = getPool();
  const res = await p.query(
    `INSERT INTO help_articles (tag, title, body, tip_text, warn_text)
     VALUES ($1, $2, $3, $4, $5)
     RETURNING *`,
    [tag || "GUIDE", title, body, tipText || "", warnText || ""]
  );
  return res.rows[0];
}

export async function adminUpdateHelpArticle(id, { tag, title, body, tipText, warnText }) {
  const p = getPool();
  const res = await p.query(
    `UPDATE help_articles
     SET tag = $2, title = $3, body = $4, tip_text = $5, warn_text = $6, updated_at = NOW()
     WHERE id = $1
     RETURNING *`,
    [id, tag || "GUIDE", title, body, tipText || "", warnText || ""]
  );
  return res.rows[0];
}

export async function adminDeleteHelpArticle(id) {
  const p = getPool();
  await p.query(`DELETE FROM help_articles WHERE id = $1`, [id]);
}
