#!/usr/bin/env node
// Pure HTTP authentication & performance-optimizing reverse proxy for antigravity-remote.
// Features:
// - HMAC-signed HttpOnly/Secure 30-day session cookie + brute-force rate limiting
// - Brotli / Gzip response compression (cuts HTML & JSON payloads by 5x-8x over mobile)
// - Immutable Cache-Control on /art/* & /icons/* + WebP MIME fix + ETag/304 on /
// - Persistent HTTP Keep-Alive connection pool to local upstream

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const AUTH_FILE = path.join(ROOT, 'auth.json');
const PUSH_STATE_FILE = path.join(ROOT, 'push-state.json');
const PUSH_PROXY_URL = process.env.HTTPS_PROXY || process.env.HTTP_PROXY || 'http://127.0.0.1:7897';
const VAPID_SUBJECT = 'mailto:antigravity-remote@local.app';
const LISTEN_HOST = process.env.AUTH_HOST || '127.0.0.1';
const LISTEN_PORT = Number(process.env.AUTH_PORT || 8791);
const UPSTREAM_HOST = process.env.UPSTREAM_HOST || '127.0.0.1';
const UPSTREAM_PORT = Number(process.env.UPSTREAM_PORT || 8790);
const COOKIE_NAME = 'ag_remote_auth';
const COOKIE_TTL_SEC = 30 * 24 * 3600;

const upstreamAgent = new http.Agent({ keepAlive: true, maxSockets: 32 });

function loadOrCreateAuth() {
  let saved = null;
  try {
    if (fs.existsSync(AUTH_FILE)) {
      saved = JSON.parse(fs.readFileSync(AUTH_FILE, 'utf8'));
    }
  } catch {
    saved = null;
  }

  const passcode = (process.env.AUTH_PASS || saved?.passcode || '').trim() ||
    crypto.randomBytes(12).toString('base64url');
  const signingKey = (saved?.signingKey || '').trim() ||
    crypto.randomBytes(32).toString('hex');

  const next = { passcode, signingKey, updatedAt: new Date().toISOString() };
  if (!saved || saved.passcode !== passcode || saved.signingKey !== signingKey) {
    fs.writeFileSync(AUTH_FILE, JSON.stringify(next, null, 2) + '\n', { mode: 0o600 });
    try { fs.chmodSync(AUTH_FILE, 0o600); } catch {}
  }
  return next;
}

const authCfg = loadOrCreateAuth();

function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function makeSessionValue() {
  const exp = Math.floor(Date.now() / 1000) + COOKIE_TTL_SEC;
  const payload = `v1.${exp}`;
  const sig = crypto.createHmac('sha256', authCfg.signingKey).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionValue(val) {
  if (!val || typeof val !== 'string') return false;
  const parts = val.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return false;
  const exp = Number(parts[1]);
  if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return false;
  const expected = crypto.createHmac('sha256', authCfg.signingKey).update(`${parts[0]}.${parts[1]}`).digest('base64url');
  return safeEqual(parts[2], expected);
}

function parseCookies(header = '') {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function makeCookieHeader(req, value, maxAge) {
  const isHttps = req.headers['x-forwarded-proto'] === 'https' || Boolean(req.headers['tailscale-user-login']);
  return `${COOKIE_NAME}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${isHttps ? '; Secure' : ''}`;
}

// Per-IP brute-force protection: 6 failed attempts -> 5 min cooldown
const failTracker = new Map();
function clientIp(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return xff || req.socket?.remoteAddress || 'unknown';
}
function isLocked(ip) {
  const rec = failTracker.get(ip);
  if (!rec) return false;
  if (rec.until && Date.now() < rec.until) return true;
  if (rec.until && Date.now() >= rec.until) failTracker.delete(ip);
  return false;
}
function recordFailure(ip) {
  const rec = failTracker.get(ip) || { count: 0, until: 0 };
  rec.count += 1;
  if (rec.count >= 6) {
    rec.until = Date.now() + 5 * 60 * 1000;
    rec.count = 0;
  }
  failTracker.set(ip, rec);
}
function clearFailure(ip) {
  failTracker.delete(ip);
}

function isPublicStaticAsset(pathname) {
  return (
    pathname === '/manifest.webmanifest' ||
    pathname === '/sw.js' ||
    pathname.startsWith('/icons/') ||
    pathname.startsWith('/art/')
  );
}

function pickEncoding(req) {
  const ae = String(req.headers['accept-encoding'] || '');
  if (ae.includes('br')) return 'br';
  if (ae.includes('gzip')) return 'gzip';
  return '';
}

function isCompressible(contentType = '') {
  return /text\/|application\/json|application\/javascript|application\/manifest\+json|image\/svg\+xml/i.test(contentType);
}

function compressBuffer(buf, enc) {
  if (enc === 'br') {
    return zlib.brotliCompressSync(buf, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 5 } });
  }
  if (enc === 'gzip') {
    return zlib.gzipSync(buf, { level: 6 });
  }
  return buf;
}

const LOGIN_HTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#F8F9F6">
<meta name="apple-mobile-web-app-capable" content="yes">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="apple-touch-icon" href="/icons/apple-touch-icon.png?v=3">
<title>Antigravity · 青笺验证</title>
<style>
  * { box-sizing: border-box; margin: 0; }
  body {
    min-height: 100dvh; display: grid; place-items: center; padding: 20px;
    background: #F8F9F6; color: #1F2B24;
    font: 15px/1.6 -apple-system, BlinkMacSystemFont, "PingFang SC", sans-serif;
    background-image:
      radial-gradient(60% 42% at 92% 0%, rgba(120, 178, 142, 0.09), transparent 68%),
      radial-gradient(50% 40% at 8% 100%, rgba(212, 198, 170, 0.12), transparent 68%);
  }
  .card {
    position: relative; overflow: hidden;
    width: 100%; max-width: 364px; background: #FFFFFF; border: 1px solid rgba(28, 48, 36, 0.08);
    border-radius: 22px; padding: 14px 20px 24px;
    box-shadow: 0 2px 8px rgba(24, 42, 31, 0.04), 0 16px 36px rgba(24, 42, 31, 0.06); text-align: center;
  }
  .canopy {
    position: relative; z-index: 1; height: 104px; border-radius: 14px; overflow: hidden; margin-bottom: 16px;
    border: 1px solid rgba(28, 48, 36, 0.08); background: #DCE9E0;
  }
  .canopy img {
    position: absolute; inset: -6px; width: calc(100% + 12px); height: calc(100% + 12px); object-fit: cover;
    transform-origin: 24% 68%; animation: sway 11s ease-in-out infinite;
  }
  @keyframes sway { 0%,100%{transform:scale(1.03) rotate(0)} 35%{transform:scale(1.055) translate(-3px,-1px) rotate(-.55deg)} 70%{transform:scale(1.045) translate(2px,1px) rotate(.4deg)} }
  h1, p.sub, form, .err { position: relative; z-index: 1; }
  h1 { font-family: "Songti SC", "STSong", "Noto Serif SC", Georgia, serif; font-size: 20px; font-weight: 700; letter-spacing: 0.03em; margin-bottom: 5px; }
  p.sub { font-size: 12.8px; color: #829187; margin-bottom: 18px; }
  form { display: flex; flex-direction: column; gap: 10px; }
  input {
    width: 100%; padding: 11px 14px; border-radius: 12px; border: 1px solid rgba(28, 48, 36, 0.14); background: #F8F9F6;
    font-size: 15px; color: #1F2B24; outline: none; text-align: center; letter-spacing: 0.04em;
  }
  input:focus { border-color: rgba(43, 107, 74, 0.42); box-shadow: 0 0 0 3px rgba(43, 107, 74, 0.16); }
  button {
    width: 100%; padding: 11px; border-radius: 12px;
    border: 1px solid rgba(43, 107, 74, 0.24);
    background: #E9F3EC;
    color: #2B6B4A; font-size: 14.5px; font-weight: 700; cursor: pointer;
    transition: background .15s, transform .12s;
  }
  button:hover { background: #DCECE1; }
  button:active { transform: scale(0.98); }
  button:disabled { opacity: 0.5; }
  .err { color: #BC454E; font-size: 13px; margin-top: 8px; min-height: 18px; }
</style>
</head>
<body>
  <div class="card">
    <div class="canopy">
      <img src="/art/canopy-soft.webp" alt="风吹树叶" decoding="async">
    </div>
    <h1>Antigravity 青笺</h1>
    <p class="sub">输入访问口令即可 30 天免密连接你的 Mac</p>
    <form id="f">
      <input id="p" type="password" placeholder="请输入访问口令" autocomplete="current-password" required>
      <button id="b" type="submit">推门进入</button>
    </form>
    <div id="e" class="err"></div>
  </div>
  <script>
    const f = document.getElementById('f'), p = document.getElementById('p'), b = document.getElementById('b'), e = document.getElementById('e');
    f.onsubmit = async (ev) => {
      ev.preventDefault();
      e.textContent = ''; b.disabled = true; b.textContent = '验证中…';
      try {
        const r = await fetch('/_auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ passcode: p.value.trim() }) });
        const d = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(d.error || '口令错误');
        location.replace(location.pathname + location.hash);
      } catch (err) {
        e.textContent = err.message; b.disabled = false; b.textContent = '推门进入'; p.select();
      }
    };
  </script>
</body>
</html>`;

const LOGIN_BUF = Buffer.from(LOGIN_HTML, 'utf8');

function readBody(req, maxBytes = 8192) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let len = 0;
    req.on('data', (c) => {
      len += c.length;
      if (len > maxBytes) { reject(new Error('Body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function proxyRequest(req, res, pathname, attempt = 0) {
  const headers = { ...req.headers, host: `${UPSTREAM_HOST}:${UPSTREAM_PORT}` };
  delete headers.cookie;
  delete headers['accept-encoding']; // let auth-proxy handle br/gzip cleanly
  const isIdempotent = req.method === 'GET' || req.method === 'HEAD';

  const upReq = http.request(
    {
      hostname: UPSTREAM_HOST,
      port: UPSTREAM_PORT,
      path: req.url,
      method: req.method,
      headers,
      // On retry after stale keep-alive socket hangup, open a clean fresh socket
      agent: attempt === 0 ? upstreamAgent : false,
    },
    (upRes) => {
      const chunks = [];
      upRes.on('data', (c) => chunks.push(c));
      upRes.on('end', () => {
        const rawBuf = Buffer.concat(chunks);
        const outHeaders = { ...upRes.headers };
        delete outHeaders['content-length'];
        delete outHeaders['transfer-encoding'];

        // Fix WebP MIME type (upstream static MIME map omits .webp)
        if (pathname.endsWith('.webp')) {
          outHeaders['content-type'] = 'image/webp';
        }

        // Aggressive static caching for images/icons + ETag for HTML shell
        if (pathname.startsWith('/art/') || pathname.startsWith('/icons/')) {
          outHeaders['cache-control'] = 'public, max-age=31536000, immutable';
        } else if (pathname === '/sw.js') {
          outHeaders['cache-control'] = 'no-cache, no-store, must-revalidate';
        } else if (pathname === '/manifest.webmanifest') {
          outHeaders['cache-control'] = 'public, max-age=600';
        } else if (pathname === '/' || pathname === '/index.html') {
          const etag = '"' + crypto.createHash('sha1').update(rawBuf).digest('base64url').slice(0, 16) + '"';
          outHeaders.etag = etag;
          outHeaders['cache-control'] = 'no-cache';
          if (req.headers['if-none-match'] === etag) {
            res.writeHead(304, outHeaders);
            return res.end();
          }
        }

        // Compress text/HTML/JSON/JS/SVG > 512 bytes with br or gzip
        const ct = String(outHeaders['content-type'] || '');
        const enc = rawBuf.length > 512 && isCompressible(ct) ? pickEncoding(req) : '';
        let finalBuf = rawBuf;
        if (enc) {
          finalBuf = compressBuffer(rawBuf, enc);
          outHeaders['content-encoding'] = enc;
          outHeaders.vary = 'Accept-Encoding';
        }
        outHeaders['content-length'] = finalBuf.length;

        res.writeHead(upRes.statusCode || 502, outHeaders);
        if (req.method === 'HEAD') return res.end();
        res.end(finalBuf);
      });
    },
  );
  upReq.on('error', (err) => {
    // Transparently retry once on stale upstream Keep-Alive race (upstream closes idle sockets at 5s)
    if (isIdempotent && attempt === 0 && !res.headersSent && (err.code === 'ECONNRESET' || err.code === 'EPIPE' || /socket hang up/i.test(err.message || ''))) {
      return proxyRequest(req, res, pathname, 1);
    }
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: `本地服务 (${UPSTREAM_PORT}) 未启动或连接失败: ${err.message}` }));
    }
  });
  if (isIdempotent) upReq.end();
  else req.pipe(upReq);
}

const HOME_DIR = path.resolve(os.homedir());
const BLOCKED_PREFIXES = [
  path.join(HOME_DIR, '.gemini', 'antigravity', 'daemon'),
];
const BLOCKED_SEGMENTS = new Set([
  '.ssh', '.gnupg', '.aws', '.kube', '.docker', '.antigravity-remote-auth',
  'Keychains', 'Cookies', 'Mail', 'Messages', 'Safari',
]);
const BLOCKED_BASENAMES = /(?:^auth\.json$|^\.env(?:\.|$)|^\.netrc$|^id_(?:rsa|ed25519|ecdsa)|\.(?:pem|key|p12|pfx)$)/i;
const IMAGE_MIME = {
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
  '.webp': 'image/webp', '.gif': 'image/gif', '.svg': 'image/svg+xml',
  '.avif': 'image/avif', '.bmp': 'image/bmp', '.ico': 'image/x-icon',
  '.heic': 'image/heic', '.heif': 'image/heif',
  '.tif': 'image/tiff', '.tiff': 'image/tiff',
};
const VIDEO_MIME = {
  '.mp4': 'video/mp4', '.mov': 'video/quicktime', '.m4v': 'video/mp4',
  '.webm': 'video/webm', '.ogv': 'video/ogg',
};
const AUDIO_MIME = {
  '.mp3': 'audio/mpeg', '.m4a': 'audio/mp4', '.wav': 'audio/wav',
  '.ogg': 'audio/ogg', '.aac': 'audio/aac', '.flac': 'audio/flac',
};
const PDF_MIME = { '.pdf': 'application/pdf' };
const ARCHIVE_EXT = new Set(['.zip']);
const EXTRA_MIME = {
  '.zip': 'application/zip', '.gz': 'application/gzip', '.tar': 'application/x-tar',
  '.7z': 'application/x-7z-compressed', '.rar': 'application/vnd.rar',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  '.doc': 'application/msword', '.xls': 'application/vnd.ms-excel', '.ppt': 'application/vnd.ms-powerpoint',
  '.csv': 'text/csv; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8', '.txt': 'text/plain; charset=utf-8',
  '.sqlite': 'application/vnd.sqlite3', '.db': 'application/vnd.sqlite3',
};

function makeContentDisposition(filename, inline = false) {
  const safeAscii = String(filename || 'file').replace(/["\\\r\n]/g, '_').replace(/[^\x20-\x7e]/g, '_') || 'file';
  const encoded = encodeURIComponent(String(filename || 'file')).replace(/['()]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return `${inline ? 'inline' : 'attachment'}; filename="${safeAscii}"; filename*=UTF-8''${encoded}`;
}

function listZipEntries(filePath, fileSize, maxEntries = 150) {
  try {
    if (fileSize < 22) return null;
    const tailLen = Math.min(fileSize, 65557);
    const fd = fs.openSync(filePath, 'r');
    try {
      const tail = Buffer.alloc(tailLen);
      fs.readSync(fd, tail, 0, tailLen, fileSize - tailLen);
      let eocd = -1;
      for (let i = tailLen - 22; i >= 0; i--) {
        if (tail.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
      }
      if (eocd === -1) return null;
      const totalEntries = tail.readUInt16LE(eocd + 10);
      const cdSize = tail.readUInt32LE(eocd + 12);
      const cdOffset = tail.readUInt32LE(eocd + 16);
      if (cdOffset === 0xffffffff || cdSize === 0xffffffff || cdOffset + cdSize > fileSize) {
        return { entries: [], totalEntries: totalEntries || 0 };
      }
      const readLen = Math.min(cdSize, 512 * 1024);
      const cd = Buffer.alloc(readLen);
      fs.readSync(fd, cd, 0, readLen, cdOffset);
      const entries = [];
      let pos = 0;
      let visibleTotal = 0;
      while (pos + 46 <= readLen) {
        if (cd.readUInt32LE(pos) !== 0x02014b50) break;
        const uncompSize = cd.readUInt32LE(pos + 24);
        const nameLen = cd.readUInt16LE(pos + 28);
        const extraLen = cd.readUInt16LE(pos + 30);
        const commentLen = cd.readUInt16LE(pos + 32);
        if (pos + 46 + nameLen > readLen) break;
        const name = cd.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
        pos += 46 + nameLen + extraLen + commentLen;
        if (!name || name.startsWith('__MACOSX/') || name.endsWith('/.DS_Store') || name === '.DS_Store') continue;
        visibleTotal += 1;
        if (entries.length < maxEntries) {
          entries.push({ name, size: uncompSize, isDir: name.endsWith('/') });
        }
      }
      return { entries, totalEntries: Math.max(visibleTotal, entries.length) };
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return null;
  }
}

function isBlockedPath(absPath) {
  if (BLOCKED_PREFIXES.some((p) => absPath === p || absPath.startsWith(p + path.sep))) return true;
  const relParts = path.relative(HOME_DIR, absPath).split(path.sep);
  return relParts.some((seg) => BLOCKED_SEGMENTS.has(seg)) || BLOCKED_BASENAMES.test(path.basename(absPath));
}

function resolveSafeLocalFile(rawUri) {
  let filePath = String(rawUri || '').trim();
  let hash = '';
  const hashIdx = filePath.indexOf('#');
  if (hashIdx !== -1) {
    hash = filePath.slice(hashIdx + 1);
    filePath = filePath.slice(0, hashIdx);
  }
  if (filePath.startsWith('file://')) {
    try {
      filePath = fileURLToPath(filePath);
    } catch {
      filePath = decodeURIComponent(filePath.replace(/^file:\/\//, ''));
    }
  } else {
    try { filePath = decodeURIComponent(filePath); } catch {}
  }
  if (filePath.startsWith('~/')) {
    filePath = path.join(HOME_DIR, filePath.slice(2));
  }
  if (!path.isAbsolute(filePath)) return { error: '仅支持绝对路径文件预览', code: 400 };
  const resolved = path.resolve(filePath);
  if (resolved !== HOME_DIR && !resolved.startsWith(HOME_DIR + path.sep)) {
    return { error: '仅允许预览当前用户目录下的文件', code: 403 };
  }
  if (isBlockedPath(resolved)) {
    return { error: '出于安全原因，禁止远程预览此敏感文件', code: 403 };
  }
  let real;
  try {
    real = fs.realpathSync(resolved);
  } catch (err) {
    if (err.code === 'EACCES' || err.code === 'EPERM') {
      return { error: 'macOS 系统隐私权限限制（TCC），当前后台服务无法直接读取该目录文件；你可以点击上方「复制路径」在电脑端查看。', code: 403, filePath: resolved };
    }
    return { error: '文件不存在或已被移动', code: 404, filePath: resolved };
  }
  if (real !== HOME_DIR && !real.startsWith(HOME_DIR + path.sep)) {
    return { error: '符号链接超出允许目录', code: 403 };
  }
  if (isBlockedPath(real)) {
    return { error: '出于安全原因，禁止远程预览此敏感文件', code: 403 };
  }
  const stat = fs.statSync(real);
  if (!stat.isFile()) return { error: '目标是文件夹，暂不支持直接预览', code: 400, filePath: real };

  // Parse optional #L10 or #L10-L25 line range
  let startLine = 0, endLine = 0;
  const lm = hash.match(/^L(\d+)(?:-L?(\d+))?$/i);
  if (lm) {
    startLine = Number(lm[1]) || 0;
    endLine = Number(lm[2] || lm[1]) || 0;
  }
  return { filePath: real, size: stat.size, startLine, endLine };
}

function sendCompressedJson(req, res, statusCode, obj) {
  const raw = Buffer.from(JSON.stringify(obj), 'utf8');
  const enc = raw.length > 512 ? pickEncoding(req) : '';
  const body = enc ? compressBuffer(raw, enc) : raw;
  const h = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': body.length,
  };
  if (enc) { h['Content-Encoding'] = enc; h.Vary = 'Accept-Encoding'; }
  res.writeHead(statusCode, h);
  res.end(body);
}

/* ---------- Documented Transcript Activity Reader (Subagents & Running Tasks) ---------- */
const BRAIN_DIR = path.join(HOME_DIR, '.gemini', 'antigravity', 'brain');
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const transcriptTailCache = new Map();

function unquoteArg(val) {
  if (typeof val !== 'string') return val;
  try { return JSON.parse(val); } catch {}
  if (val.startsWith('"')) {
    const truncM = val.match(/\n?<truncated \d+ bytes>\s*$/);
    const body = (truncM ? val.slice(1, truncM.index) : val.slice(1)).replace(/\\+$/, '');
    try {
      const decoded = JSON.parse(`"${body}"`);
      return truncM ? `${decoded}\n\n…（内容较长，紧凑日志仅保留前段）` : decoded;
    } catch {
      return body.replace(/\\n/g, '\n').replace(/\\t/g, '\t').replace(/\\"/g, '"').replace(/\\\\/g, '\\');
    }
  }
  return val;
}

function readTranscriptTail(convId, maxBytes = 512 * 1024) {
  if (!UUID_RE.test(String(convId || ''))) return null;
  const filePath = path.join(BRAIN_DIR, convId, '.system_generated', 'logs', 'transcript.jsonl');
  let st;
  try { st = fs.statSync(filePath); } catch { return null; }
  const cacheKey = `${convId}:${maxBytes}`;
  const cached = transcriptTailCache.get(cacheKey);
  if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
    return cached.data;
  }
  const len = Math.min(st.size, maxBytes);
  if (len <= 0) return null;
  let buf;
  try {
    const fd = fs.openSync(filePath, 'r');
    try {
      buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, st.size - len);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return null;
  }
  const rawLines = buf.toString('utf8').split('\n');
  if (st.size > len) rawLines.shift(); // drop truncated leading line
  const entries = [];
  for (const line of rawLines) {
    if (!line || line[0] !== '{') continue;
    try { entries.push(JSON.parse(line)); } catch {}
  }
  const data = { entries, mtimeMs: st.mtimeMs, size: st.size, updatedAt: st.mtime.toISOString() };
  if (transcriptTailCache.size > 160) {
    const firstKey = transcriptTailCache.keys().next().value;
    if (firstKey) transcriptTailCache.delete(firstKey);
  }
  transcriptTailCache.set(cacheKey, { mtimeMs: st.mtimeMs, size: st.size, data });
  return data;
}

const subagentHeadCache = new Map();
function isSubagentTranscript(convId) {
  if (!UUID_RE.test(String(convId || ''))) return false;
  const cached = subagentHeadCache.get(convId);
  if (cached !== undefined) return cached;
  const filePath = path.join(BRAIN_DIR, convId, '.system_generated', 'logs', 'transcript.jsonl');
  let fd;
  try {
    fd = fs.openSync(filePath, 'r');
    const buf = Buffer.allocUnsafe(512);
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    if (n <= 0) return false;
    const head = buf.subarray(0, n).toString('utf8').split('\n')[0].trim();
    if (!head || head[0] !== '{') return false;
    // Step 0 metadata ("step_index":0,"source":"SYSTEM","type":"SYSTEM_MESSAGE") appears before "content",
    // so prefix matching avoids JSON.parse failures on multi-KB subagent initial prompts.
    const metaPrefix = head.split('"content"')[0];
    const isSub = /"type"\s*:\s*"SYSTEM_MESSAGE"/.test(metaPrefix);
    if (subagentHeadCache.size > 400) subagentHeadCache.clear();
    subagentHeadCache.set(convId, isSub);
    return isSub;
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch {}
    }
  }
}

function describeToolCall(tc) {
  const name = String(tc?.name || '');
  const args = tc?.args || tc?.arguments || {};
  const g = (k) => unquoteArg(args[k]);
  if (name === 'run_command') {
    const sum = String(g('toolSummary') || '').trim();
    const cmd = String(g('CommandLine') || '').trim().split('\n')[0];
    return { name, label: '终端', summary: (sum || cmd).slice(0, 96) };
  }
  if (name === 'read_file' || name === 'view_file') {
    const p = String(g('Path') || g('AbsolutePath') || '');
    return { name, label: '读文件', summary: p ? path.basename(p) : '' };
  }
  if (name === 'edit_file' || name === 'replace_file_content' || name === 'multi_replace_file_content') {
    const p = String(g('Path') || g('TargetFile') || '');
    return { name, label: '改代码', summary: p ? path.basename(p) : '' };
  }
  if (name === 'write_file' || name === 'write_to_file') {
    const p = String(g('Path') || g('TargetFile') || '');
    return { name, label: '写文件', summary: p ? path.basename(p) : '' };
  }
  if (name === 'invoke_subagent') {
    return { name, label: '子代理', summary: String(g('Role') || g('TypeName') || '').slice(0, 80) };
  }
  if (name === 'send_message') {
    return { name, label: '发消息', summary: String(g('Recipient') || '').slice(0, 8) };
  }
  if (name === 'manage_subagents') {
    return { name, label: '管理子代理', summary: String(g('Action') || '') };
  }
  if (name === 'schedule') {
    const dur = g('DurationSeconds');
    const cron = g('CronExpression');
    const prm = String(g('Prompt') || '').trim();
    const head = dur ? `${dur}s` : String(cron || '');
    return { name, label: '定时', summary: [head, prm.slice(0, 56)].filter(Boolean).join(' · ') };
  }
  if (name === 'enter_plan_mode') {
    return { name, label: '规划模式', summary: String(g('reason') || '').slice(0, 80) };
  }
  if (name === 'exit_plan_mode') {
    return { name, label: '输出计划', summary: String(g('plan') || '').replace(/\s+/g, ' ').trim().slice(0, 80) };
  }
  if (name === 'search_web') {
    return { name, label: '搜索', summary: String(g('query') || '').slice(0, 80) };
  }
  if (name === 'run_workflow') {
    return { name, label: '工作流', summary: String(g('Description') || '').slice(0, 80) };
  }
  if (name === 'update_focus') {
    return { name, label: '聚焦', summary: String(g('focus') || '').slice(0, 96) };
  }
  if (name === 'update_steps') {
    const raw = g('steps');
    const arr = Array.isArray(raw) ? raw : [];
    const cur = arr.find((x) => x && x.status === 'in_progress') || arr[arr.length - 1];
    return { name, label: '阶段进度', summary: cur?.title ? String(cur.title).slice(0, 80) : `${arr.length} 步` };
  }
  return { name, label: name || '工具', summary: '' };
}

function extractBgTasksFromEntries(entries) {
  const tasks = new Map();
  let lastToolDesc = '';
  let lastToolKind = 'command';
  let lastToolMeta = null;
  let pendingBgCalls = [];
  for (const s of entries) {
    if (s.type === 'PLANNER_RESPONSE' && Array.isArray(s.tool_calls)) {
      pendingBgCalls = [];
      for (const tc of s.tool_calls) {
        const args = tc.args || tc.arguments || {};
        if (tc.name === 'run_command' || tc.name === 'schedule' || tc.name === 'run_workflow') {
          const d = describeToolCall(tc);
          const desc = d.summary || '';
          const kind = tc.name === 'schedule' ? 'schedule' : tc.name === 'run_workflow' ? 'workflow' : 'command';
          const isDaemon = Boolean(unquoteArg(args.IsDaemon));
          let meta;
          if (tc.name === 'schedule') {
            const durSec = Number(unquoteArg(args.DurationSeconds) || 0);
            const cond = String(unquoteArg(args.TimerCondition) || '');
            meta = { desc, kind, durSec: Number.isFinite(durSec) && durSec > 0 ? durSec : 0, timerCondition: cond, isDaemon };
          } else {
            const cmdRaw = String(unquoteArg(args.CommandLine) || '').trim();
            meta = { desc, kind, cmdRaw, durSec: 0, timerCondition: '', isDaemon };
          }
          if (desc) lastToolDesc = desc;
          lastToolKind = kind;
          lastToolMeta = meta;
          pendingBgCalls.push(meta);
        }
        if (tc.name === 'manage_task') {
          const action = String(unquoteArg(args.Action) || '');
          const tid = String(unquoteArg(args.TaskId) || '');
          if (action === 'kill' && tid && tasks.has(tid)) {
            tasks.get(tid).status = 'done';
          }
        }
      }
    } else if (s.type === 'GENERIC' && typeof s.content === 'string') {
      if (/No background tasks are currently running\./i.test(s.content)) {
        for (const rec of tasks.values()) rec.status = 'done';
      }
      const stMatch = s.content.match(/Task:\s*([^\s\n]+)\s*\nStatus:\s*(DONE|FAILED|CANCELED|CANCELLED|KILLED|ERROR)/i);
      if (stMatch && tasks.has(stMatch[1].trim())) {
        tasks.get(stMatch[1].trim()).status = 'done';
      }
      const m = s.content.match(/background task with task id:\s*([^\s\n]+)/i);
      if (m) {
        const taskId = m[1].trim();
        const dm = s.content.match(/Task Description:\s*([^\n]+)/i);
        const lm = s.content.match(/Task logs are available at:\s*(file:\/\/\/[^\s\n]+)/i);
        const rawTaskDesc = dm ? dm[1].trim() : '';
        let matchedCall = null;
        if (pendingBgCalls.length) {
          let matchIdx = -1;
          if (rawTaskDesc) {
            matchIdx = pendingBgCalls.findIndex((c) =>
              (c.cmdRaw && (c.cmdRaw.includes(rawTaskDesc.slice(0, 32)) || rawTaskDesc.includes(c.cmdRaw.slice(0, 32)))) ||
              (c.desc && (c.desc.includes(rawTaskDesc.slice(0, 24)) || rawTaskDesc.includes(c.desc.slice(0, 24))))
            );
          }
          if (matchIdx < 0) matchIdx = 0;
          matchedCall = pendingBgCalls.splice(matchIdx, 1)[0];
        }
        const meta = matchedCall || lastToolMeta;
        const kind = matchedCall?.kind || lastToolKind;
        const desc = (matchedCall?.desc || rawTaskDesc || lastToolDesc || taskId).slice(0, 100);
        const isSched = kind === 'schedule' || /timer|cron|schedule/i.test(desc);
        const createdMs = s.created_at ? Date.parse(s.created_at) : NaN;
        const expiresAt = isSched && meta?.durSec && Number.isFinite(createdMs)
          ? createdMs + meta.durSec * 1000
          : 0;
        tasks.set(taskId, {
          id: taskId,
          stepIndex: s.step_index,
          kind: isSched ? 'schedule' : kind,
          description: desc,
          logUri: lm ? lm[1].trim() : '',
          timerCondition: isSched ? (meta?.timerCondition || '') : '',
          isDaemon: Boolean(meta?.isDaemon),
          expiresAt,
          createdAt: s.created_at || '',
          status: s.status === 'RUNNING' ? 'running' : 'done',
        });
      }
    } else if (s.type === 'SYSTEM_MESSAGE' && typeof s.content === 'string') {
      if (/All your subagents and background tasks have been stopped/i.test(s.content)) {
        for (const rec of tasks.values()) rec.status = 'done';
      }
      const senderMatch = s.content.match(/sender=([^\s\n<>]+)/i);
      const senderId = senderMatch ? senderMatch[1].trim() : '';
      for (const [tid, rec] of tasks.entries()) {
        if (s.content.includes(`sender=${tid}`) || s.content.includes(`"${tid}"`)) {
          rec.status = 'done';
        } else if (rec.kind === 'schedule' && rec.timerCondition) {
          if (rec.timerCondition === 'any' || (senderId && senderId === rec.timerCondition)) {
            rec.status = 'done';
          }
        }
      }
    }
  }
  const now = Date.now();
  return [...tasks.values()]
    .filter((t) => t.status === 'running' && (!t.expiresAt || now <= t.expiresAt + 20000))
    .map(({ timerCondition, ...rest }) => rest);
}

function summarizeSubagentState(subId, meta) {
  const tail = readTranscriptTail(subId, 96 * 1024);
  const now = Date.now();
  const sentOrCreatedMs = Date.parse(meta.lastSentAt || meta.createdAt || '');
  const recentlyTriggered = Number.isFinite(sentOrCreatedMs) && now - sentOrCreatedMs < 150000;
  if (!tail || !tail.entries.length) {
    return {
      ...meta,
      status: meta.killed ? 'killed' : (meta.repliedAt ? 'done' : (recentlyTriggered ? 'running' : 'idle')),
      steps: 0,
      ageSec: null,
      updatedAt: meta.createdAt || '',
      lastAction: meta.lastReply || '',
      activeTask: null,
    };
  }
  const entries = tail.entries;
  const last = entries[entries.length - 1];
  const ageSec = Math.max(0, Math.round((now - tail.mtimeMs) / 1000));
  const steps = Number.isFinite(last.step_index) ? last.step_index + 1 : entries.length;
  const activeTasks = extractBgTasksFromEntries(entries);
  const activeTask = activeTasks[activeTasks.length - 1] || null;
  const pendingFollowUp = Boolean(
    !meta.repliedAt &&
    meta.lastSentAt &&
    Number.isFinite(sentOrCreatedMs) &&
    now - sentOrCreatedMs < 180000 &&
    sentOrCreatedMs > tail.mtimeMs - 3000
  );

  let lastAction = '';
  for (let i = entries.length - 1; i >= Math.max(0, entries.length - 8); i--) {
    const s = entries[i];
    if (s.type === 'PLANNER_RESPONSE') {
      if (Array.isArray(s.tool_calls) && s.tool_calls.length) {
        const d = describeToolCall(s.tool_calls[s.tool_calls.length - 1]);
        lastAction = d.summary ? `${d.label}：${d.summary}` : d.label;
        break;
      }
      if (s.content && String(s.content).trim()) {
        lastAction = String(s.content).replace(/\s+/g, ' ').trim().slice(0, 90);
        break;
      }
    }
  }
  if (!lastAction && activeTask) lastAction = `后台任务：${activeTask.description}`;

  const lastIsToolCall = last.type === 'PLANNER_RESPONSE' && Array.isArray(last.tool_calls) && last.tool_calls.length > 0;
  const lastIsFinalReply = last.type === 'PLANNER_RESPONSE' && (!last.tool_calls || last.tool_calls.length === 0) && last.status === 'DONE';
  const recentUnrepliedHandoff = Boolean(!meta.repliedAt && lastIsFinalReply && ageSec < 30);

  let status = 'idle';
  if (meta.killed) {
    status = 'killed';
  } else if (
    pendingFollowUp ||
    recentUnrepliedHandoff ||
    last.status === 'RUNNING' ||
    (activeTask && ageSec < 900) ||
    (lastIsToolCall && ageSec < 600) ||
    ((last.type === 'GENERIC' || last.type === 'USER_INPUT' || last.type === 'SYSTEM_MESSAGE') && ageSec < (!meta.repliedAt ? 480 : 240))
  ) {
    status = 'running';
  } else if (lastIsFinalReply || meta.repliedAt) {
    status = 'done';
  }

  return {
    ...meta,
    status,
    steps,
    ageSec,
    updatedAt: tail.updatedAt,
    lastAction,
    activeTask,
  };
}

function classifyMediaKind(mimeType = '', ext = '') {
  const mt = String(mimeType || '').toLowerCase();
  const e = String(ext || '').toLowerCase();
  if (mt.startsWith('image/') || IMAGE_MIME[e]) return 'image';
  if (mt.startsWith('video/') || VIDEO_MIME[e]) return 'video';
  if (mt.startsWith('audio/') || AUDIO_MIME[e]) return 'audio';
  if (mt === 'application/pdf' || PDF_MIME[e]) return 'pdf';
  return 'file';
}

function parseConversationActivity(convId, maxBytes = 512 * 1024, includeMedia = false) {
  const tail = readTranscriptTail(convId, maxBytes);
  if (!tail) return { convId, liveStep: null, activeTasks: [], subagents: [], runningSubagentCount: 0, runningTaskCount: 0, planSteps: [], planActive: false, planModeActive: false, focus: '', contextStats: null, ...(includeMedia ? { stepMedia: {}, stepTimes: {}, stepThinking: {}, stepErrors: {}, checkpointSteps: [], stepPlans: {}, latestPlan: null, artifactNotes: [] } : {}) };
  const entries = tail.entries;
  const pendingInvokes = [];
  const subMap = new Map();
  const stepMedia = includeMedia ? {} : null;
  const stepTimes = includeMedia ? {} : null;
  const thinkingList = includeMedia ? [] : null;
  const stepErrors = includeMedia ? {} : null;
  const checkpointSteps = includeMedia ? [] : null;
  const stepPlansList = includeMedia ? [] : null;
  const artifactNotesMap = includeMedia ? new Map() : null;
  let lastUserStepIdx = -1;
  let latestPlanSteps = [];
  let planStepIdx = -1;
  let latestFocus = '';
  let focusStepIdx = -1;
  let planModeActive = false;
  let contextStats = null;

  for (const s of entries) {
    const sIdx = Number.isFinite(s.step_index) ? s.step_index : -1;
    if (s.type === 'USER_INPUT' && sIdx >= 0) {
      lastUserStepIdx = Math.max(lastUserStepIdx, sIdx);
    }
    if (includeMedia && sIdx >= 0 && s.type === 'CHECKPOINT') {
      checkpointSteps.push(sIdx);
    }
    if (includeMedia && sIdx >= 0 && s.created_at && (s.type === 'USER_INPUT' || s.type === 'PLANNER_RESPONSE' || s.type === 'ERROR_MESSAGE')) {
      stepTimes[String(sIdx)] = s.created_at;
    }
    if (includeMedia && sIdx >= 0 && (s.type === 'ERROR_MESSAGE' || s.status === 'ERROR')) {
      const errTxt = String(s.error || s.content || '').trim();
      if (errTxt) stepErrors[String(sIdx)] = errTxt.slice(0, 420);
    }
    if (s.type === 'PLANNER_RESPONSE') {
      const inTok = Number(s.input_tokens || 0);
      const cacheTok = Number(s.cache_read_tokens || 0);
      const outTok = Number(s.output_tokens || 0);
      if (inTok > 0 || cacheTok > 0) {
        const ctx = inTok + cacheTok;
        contextStats = {
          contextTokens: ctx,
          inputTokens: inTok,
          cacheReadTokens: cacheTok,
          outputTokens: outTok,
          cacheHitPct: ctx > 0 ? Math.round((cacheTok / ctx) * 100) : 0,
          model: s.model || '',
        };
      }
      if (includeMedia && sIdx >= 0 && typeof s.thinking === 'string' && s.thinking.trim()) {
        thinkingList.push([String(sIdx), s.thinking.trim().slice(0, 2800)]);
      }
    }
    if (includeMedia && Array.isArray(s.media) && s.media.length && sIdx >= 0) {
      const items = [];
      for (const m of s.media) {
        if (!m || typeof m.uri !== 'string' || !m.uri.trim()) continue;
        const resolved = resolveSafeLocalFile(m.uri);
        if (resolved.error) continue;
        const ext = path.extname(resolved.filePath).toLowerCase();
        const kind = classifyMediaKind(m.mime_type, ext);
        const enc = encodeURIComponent(resolved.filePath);
        items.push({
          uri: resolved.filePath,
          name: path.basename(resolved.filePath),
          mimeType: m.mime_type || IMAGE_MIME[ext] || VIDEO_MIME[ext] || AUDIO_MIME[ext] || PDF_MIME[ext] || EXTRA_MIME[ext] || 'application/octet-stream',
          kind,
          size: resolved.size,
          rawUrl: `/_files/raw?uri=${enc}`,
          downloadUrl: `/_files/raw?uri=${enc}&download=1`,
        });
      }
      if (items.length) stepMedia[String(s.step_index)] = items;
    }
    if (s.type === 'PLANNER_RESPONSE' && Array.isArray(s.tool_calls)) {
      for (const tc of s.tool_calls) {
        const args = tc.args || tc.arguments || {};
        if (tc.name === 'invoke_subagent') {
          pendingInvokes.push({
            role: String(unquoteArg(args.Role) || unquoteArg(args.TypeName) || 'Subagent').slice(0, 80),
            typeName: String(unquoteArg(args.TypeName) || 'self'),
            model: String(unquoteArg(args.Model) || ''),
            workspace: String(unquoteArg(args.Workspace) || ''),
            prompt: String(unquoteArg(args.Prompt) || '').slice(0, 240),
            createdAt: s.created_at || '',
          });
        } else if (tc.name === 'send_message') {
          const rec = String(unquoteArg(args.Recipient) || '').trim();
          if (UUID_RE.test(rec)) {
            if (subMap.has(rec)) {
              const sub = subMap.get(rec);
              sub.repliedAt = null;
              sub.killed = false;
              sub.lastSentAt = s.created_at || '';
            } else {
              // Subagent may have been spawned before the 384KB transcript tail
              subMap.set(rec, {
                id: rec,
                parentId: convId,
                stepIndex: s.step_index,
                role: 'Subagent',
                typeName: 'self',
                model: '',
                workspace: '',
                createdAt: s.created_at || '',
                lastSentAt: s.created_at || '',
                killed: false,
                repliedAt: null,
                lastReply: '',
              });
            }
          }
        } else if (tc.name === 'update_steps') {
          const parsed = unquoteArg(args.steps);
          if (Array.isArray(parsed) && parsed.length) {
            latestPlanSteps = parsed
              .filter((x) => x && typeof x.title === 'string')
              .slice(0, 14)
              .map((x) => ({ title: String(x.title).slice(0, 120), status: String(x.status || 'pending') }));
            if (Number.isFinite(s.step_index)) planStepIdx = s.step_index;
          }
        } else if (tc.name === 'update_focus') {
          const f = String(unquoteArg(args.focus) || '').trim();
          if (f) {
            latestFocus = f.slice(0, 140);
            if (Number.isFinite(s.step_index)) focusStepIdx = s.step_index;
          }
        } else if (tc.name === 'enter_plan_mode') {
          planModeActive = true;
        } else if (tc.name === 'exit_plan_mode') {
          planModeActive = false;
          if (includeMedia && sIdx >= 0) {
            const ptxt = String(unquoteArg(args.plan) || '').trim();
            if (ptxt) {
              const firstLine = (ptxt.split('\n').find((l) => l.trim()) || '执行计划').replace(/^#+\s*/, '').slice(0, 80);
              stepPlansList.push([String(sIdx), { stepIndex: sIdx, title: firstLine, text: ptxt.slice(0, 12000), createdAt: s.created_at || '' }]);
            }
          }
        } else if (includeMedia && (tc.name === 'write_file' || tc.name === 'edit_file' || tc.name === 'write_to_file') && args.ArtifactMetadata) {
          const am = unquoteArg(args.ArtifactMetadata);
          const fp = String(unquoteArg(args.Path || args.TargetFile) || '').trim();
          if (am && typeof am === 'object' && fp) {
            artifactNotesMap.set(fp, {
              path: fp,
              name: path.basename(fp),
              summary: String(am.Summary || '').slice(0, 240),
              userFacing: Boolean(am.UserFacing),
              requestFeedback: Boolean(am.RequestFeedback),
              stepIndex: sIdx,
              inCurrentTurn: false,
            });
          }
        } else if (tc.name === 'manage_subagents') {
          const action = String(unquoteArg(args.Action) || '');
          if (action === 'kill_all') {
            for (const sub of subMap.values()) sub.killed = true;
          } else if (action === 'kill') {
            const ids = unquoteArg(args.ConversationIds);
            if (Array.isArray(ids)) {
              for (const id of ids) {
                if (subMap.has(id)) subMap.get(id).killed = true;
              }
            }
          }
        }
      }
    } else if (s.type === 'GENERIC' && typeof s.content === 'string' && s.content.includes('Created the following subagent:')) {
      const m = s.content.match(/"conversationId"\s*:\s*"([0-9a-f-]{36})"/i);
      if (m) {
        const subId = m[1];
        const inv = pendingInvokes.shift() || {};
        subMap.set(subId, {
          id: subId,
          parentId: convId,
          stepIndex: s.step_index,
          role: inv.role || 'Subagent',
          typeName: inv.typeName || 'self',
          model: inv.model || '',
          workspace: inv.workspace || '',
          createdAt: s.created_at || inv.createdAt || '',
          lastSentAt: s.created_at || inv.createdAt || '',
          killed: false,
          repliedAt: null,
          lastReply: '',
        });
      }
    } else if (s.type === 'GENERIC' && typeof s.content === 'string' && s.content.includes('Message sent to "')) {
      const sm = s.content.match(/Message sent to "([0-9a-f-]{36})"/i);
      if (sm) {
        const rec = sm[1];
        if (subMap.has(rec)) {
          const sub = subMap.get(rec);
          sub.repliedAt = null;
          sub.killed = false;
          sub.lastSentAt = s.created_at || sub.lastSentAt || '';
        } else {
          subMap.set(rec, {
            id: rec,
            parentId: convId,
            stepIndex: s.step_index,
            role: 'Subagent',
            typeName: 'self',
            model: '',
            workspace: '',
            createdAt: s.created_at || '',
            lastSentAt: s.created_at || '',
            killed: false,
            repliedAt: null,
            lastReply: '',
          });
        }
      }
    } else if (s.type === 'SYSTEM_MESSAGE' && typeof s.content === 'string') {
      if (/All your subagents and background tasks have been stopped/i.test(s.content)) {
        for (const sub of subMap.values()) sub.killed = true;
      }
      const sm = s.content.match(/sender=([0-9a-f-]{36})/i);
      if (sm && subMap.has(sm[1])) {
        const sub = subMap.get(sm[1]);
        sub.repliedAt = s.created_at || tail.updatedAt;
        const cm = s.content.match(/content=([\s\S]*?)(?:<\/SYSTEM_MESSAGE>|$)/);
        if (cm) sub.lastReply = cm[1].replace(/\s+/g, ' ').trim().slice(0, 140);
      }
      const cm2 = s.content.match(/Subagent\s+"([0-9a-f-]{36})"\s+has been explicitly canceled/i);
      if (cm2 && subMap.has(cm2[1])) {
        subMap.get(cm2[1]).killed = true;
      }
    }
  }

  const activeTasks = extractBgTasksFromEntries(entries);
  const subagents = [...subMap.values()].map((meta) => summarizeSubagentState(meta.id, meta));
  subagents.sort((a, b) => {
    const rank = { running: 0, idle: 1, done: 2, killed: 3 };
    const dr = (rank[a.status] ?? 9) - (rank[b.status] ?? 9);
    if (dr !== 0) return dr;
    return String(b.updatedAt || b.createdAt || '').localeCompare(String(a.updatedAt || a.createdAt || ''));
  });

  const focusCurrent = focusStepIdx > lastUserStepIdx ? latestFocus : '';
  const planInCurrentTurn = planStepIdx > lastUserStepIdx;
  const planHasOpen = latestPlanSteps.some((x) => x.status === 'in_progress' || x.status === 'pending');

  // Live step for the parent conversation itself
  let liveStep = null;
  let lastTurnFinal = false;
  if (entries.length) {
    const last = entries[entries.length - 1];
    const ageSec = Math.max(0, Math.round((Date.now() - tail.mtimeMs) / 1000));
    const lastHasTools = last.type === 'PLANNER_RESPONSE' && Array.isArray(last.tool_calls) && last.tool_calls.length > 0;
    const effectiveLast = (last.type === 'CHECKPOINT' && entries.length >= 2) ? entries[entries.length - 2] : last;
    lastTurnFinal = Boolean(
      effectiveLast &&
      effectiveLast.type === 'PLANNER_RESPONSE' &&
      effectiveLast.status === 'DONE' &&
      (!Array.isArray(effectiveLast.tool_calls) || effectiveLast.tool_calls.length === 0)
    );
    if (last.status === 'RUNNING' || (lastHasTools && ageSec < 120) || ((last.type === 'GENERIC' || last.type === 'USER_INPUT' || last.type === 'SYSTEM_MESSAGE') && ageSec < 30)) {
      let label = '执行中', summary = '';
      for (let i = entries.length - 1; i >= Math.max(0, entries.length - 4); i--) {
        if (entries[i].type === 'PLANNER_RESPONSE' && Array.isArray(entries[i].tool_calls) && entries[i].tool_calls.length) {
          const d = describeToolCall(entries[i].tool_calls[entries[i].tool_calls.length - 1]);
          label = d.label; summary = d.summary;
          break;
        }
      }
      if (focusCurrent && (!summary || label === '聚焦' || label === '工具')) {
        label = '正在进行';
        summary = focusCurrent;
      }
      liveStep = { active: true, label, summary, ageSec };
    }
  }

  const runningSubagentCount = subagents.filter((x) => x.status === 'running').length;
  const stepThinking = includeMedia ? Object.fromEntries(thinkingList.slice(-24)) : undefined;
  const stepPlans = includeMedia ? Object.fromEntries(stepPlansList.slice(-6)) : undefined;
  const latestPlan = includeMedia && stepPlansList.length ? stepPlansList[stepPlansList.length - 1][1] : null;
  const artifactNotes = includeMedia
    ? [...artifactNotesMap.values()]
        .map((a) => ({ ...a, inCurrentTurn: a.stepIndex > lastUserStepIdx }))
        .slice(-20)
        .reverse()
    : undefined;
  return {
    convId,
    updatedAt: tail.updatedAt,
    liveStep,
    activeTasks,
    subagents: subagents.slice(0, 16),
    runningSubagentCount,
    runningTaskCount: activeTasks.length,
    blockingTaskCount: activeTasks.filter((t) => !t.isDaemon).length,
    lastTurnFinal,
    planSteps: latestPlanSteps,
    planActive: Boolean(latestPlanSteps.length && (planHasOpen || planInCurrentTurn)),
    planModeActive,
    focus: focusCurrent,
    contextStats,
    ...(includeMedia ? { stepMedia, stepTimes, stepThinking, stepErrors, checkpointSteps, stepPlans, latestPlan, artifactNotes } : {}),
  };
}

function getActiveOverview(requestedIds = []) {
  const candidateIds = new Set();
  for (const id of requestedIds.slice(0, 24)) {
    if (UUID_RE.test(id)) candidateIds.add(id);
  }
  const now = Date.now();
  try {
    for (const ent of fs.readdirSync(BRAIN_DIR, { withFileTypes: true })) {
      if (!ent.isDirectory() || !UUID_RE.test(ent.name)) continue;
      const tp = path.join(BRAIN_DIR, ent.name, '.system_generated', 'logs', 'transcript.jsonl');
      try {
        const st = fs.statSync(tp);
        if (now - st.mtimeMs <= 3 * 3600 * 1000) candidateIds.add(ent.name);
      } catch {}
    }
  } catch {}

  const parsed = new Map();
  const childSet = new Set();
  for (const id of candidateIds) {
    const info = parseConversationActivity(id);
    parsed.set(id, info);
    for (const s of info.subagents) childSet.add(s.id);
  }

  const byParent = {};
  const runningSubagents = [];
  const activeTasks = [];

  for (const [id, info] of parsed.entries()) {
    if (childSet.has(id) || isSubagentTranscript(id)) continue; // skip subagents from top-level parent map
    const runSubs = info.subagents.filter((s) => s.status === 'running');
    if (runSubs.length || info.activeTasks.length || info.subagents.length || info.liveStep) {
      byParent[id] = {
        runningSubagentCount: runSubs.length,
        totalSubagents: info.subagents.length,
        runningTaskCount: info.activeTasks.length,
        liveStep: info.liveStep,
        runningSubagents: runSubs,
        activeTasks: info.activeTasks,
      };
    }
    for (const s of runSubs) runningSubagents.push(s);
    for (const t of info.activeTasks) activeTasks.push({ ...t, parentId: id });
  }
  runningSubagents.sort((a, b) => (a.ageSec ?? 9999) - (b.ageSec ?? 9999));
  return { byParent, runningSubagents, activeTasks, childIds: [...childSet] };
}

function readSubagentDetail(subId, tailLimit = 45) {
  const tail = readTranscriptTail(subId, 256 * 1024);
  if (!tail) return { error: '找不到该子 Agent 的运行日志', code: 404 };
  const entries = tail.entries;
  const state = summarizeSubagentState(subId, { id: subId, killed: false, repliedAt: null, createdAt: '' });
  const slice = entries.slice(-Math.min(Math.max(tailLimit, 10), 80));
  const items = [];
  for (const s of slice) {
    if (s.type === 'USER_INPUT') {
      const txt = String(s.content || '').replace(/<\/?USER_REQUEST>/g, '').replace(/<ADDITIONAL_METADATA>[\s\S]*?<\/ADDITIONAL_METADATA>/g, '').trim();
      if (txt) items.push({ idx: s.step_index, role: 'user', status: s.status, createdAt: s.created_at, text: txt.slice(0, 2000) });
    } else if (s.type === 'PLANNER_RESPONSE') {
      const tools = Array.isArray(s.tool_calls) ? s.tool_calls.map(describeToolCall) : [];
      const txt = String(s.content || '').trim();
      if (txt || tools.length) {
        items.push({ idx: s.step_index, role: 'agent', status: s.status, createdAt: s.created_at, text: txt.slice(0, 6000), tools });
      }
    } else if (s.type === 'GENERIC') {
      const txt = String(s.content || '');
      const bm = txt.match(/background task with task id:\s*([^\s\n]+)/i);
      if (bm || s.status === 'RUNNING' || s.status === 'ERROR') {
        items.push({
          idx: s.step_index,
          role: 'tool',
          status: s.status,
          createdAt: s.created_at,
          isBackgroundTask: Boolean(bm),
          taskId: bm ? bm[1] : '',
          text: txt.slice(0, 600),
        });
      }
    } else if (s.type === 'ERROR_MESSAGE') {
      items.push({ idx: s.step_index, role: 'system', status: s.status, createdAt: s.created_at, text: String(s.error || s.content || '').slice(0, 600) });
    }
  }
  return {
    id: subId,
    status: state.status,
    steps: state.steps,
    ageSec: state.ageSec,
    updatedAt: state.updatedAt,
    lastAction: state.lastAction,
    activeTask: state.activeTask,
    items,
  };
}

/* ---------- Background Web Push Engine (RFC 8291 aes128gcm + RFC 8292 VAPID ES256) ---------- */
function b64u(buf) {
  return Buffer.from(buf).toString('base64url');
}

function hashEndpoint(endpoint) {
  return crypto.createHash('sha256').update(String(endpoint || '')).digest('base64url').slice(0, 12);
}

function isSafePushEndpoint(rawUrl) {
  let u;
  try { u = new URL(String(rawUrl || '')); } catch { return null; }
  if (u.protocol !== 'https:') return null;
  const h = u.hostname.toLowerCase();
  if (!h || h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return null;
  if (/^(?:127\.|10\.|192\.168\.|169\.254\.|0\.|172\.(?:1[6-9]|2\d|3[01])\.|\[?::1\]?|\[?fc|\[?fd|\[?fe80)/i.test(h)) return null;
  return u;
}

function loadOrCreatePushState() {
  let saved = null;
  try {
    if (fs.existsSync(PUSH_STATE_FILE)) {
      saved = JSON.parse(fs.readFileSync(PUSH_STATE_FILE, 'utf8'));
    }
  } catch {
    saved = null;
  }
  if (saved?.vapid?.publicKey && saved?.vapid?.privateJwk && Array.isArray(saved.subs)) {
    return saved;
  }
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const pubJwk = publicKey.export({ format: 'jwk' });
  const privJwk = privateKey.export({ format: 'jwk' });
  const rawPub = Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(pubJwk.x, 'base64url'),
    Buffer.from(pubJwk.y, 'base64url'),
  ]);
  const state = {
    vapid: { publicKey: b64u(rawPub), privateJwk: privJwk },
    subs: Array.isArray(saved?.subs) ? saved.subs : [],
    lastEvent: null,
  };
  savePushState(state);
  return state;
}

function savePushState(state = pushState) {
  try {
    fs.writeFileSync(PUSH_STATE_FILE, JSON.stringify(state, null, 2) + '\n', { mode: 0o600 });
    try { fs.chmodSync(PUSH_STATE_FILE, 0o600); } catch {}
  } catch (err) {
    console.error('[push] failed to save push-state:', err.message);
  }
}

const pushState = loadOrCreatePushState();
const vapidPrivateKeyObj = crypto.createPrivateKey({ key: pushState.vapid.privateJwk, format: 'jwk' });

function upsertPushSubscription(sub, ua = '') {
  if (!sub || typeof sub !== 'object') throw new Error('缺少订阅对象');
  const u = isSafePushEndpoint(sub.endpoint);
  if (!u) throw new Error('无效的推送地址（仅支持公网 HTTPS Web Push 服务）');
  const p256dh = String(sub.keys?.p256dh || '').trim();
  const auth = String(sub.keys?.auth || '').trim();
  const uaPub = Buffer.from(p256dh, 'base64url');
  const authBuf = Buffer.from(auth, 'base64url');
  if (uaPub.length !== 65 || uaPub[0] !== 0x04 || authBuf.length !== 16) {
    throw new Error('订阅密钥格式无效');
  }
  const id = hashEndpoint(sub.endpoint);
  const shortUa = String(ua || '').slice(0, 120);
  const existing = pushState.subs.find((x) => x.id === id);
  if (existing) {
    existing.endpoint = sub.endpoint;
    existing.keys = { p256dh, auth };
    existing.host = u.host;
    existing.ua = shortUa || existing.ua;
    existing.updatedAt = new Date().toISOString();
    savePushState();
    return existing;
  }
  const rec = {
    id,
    endpoint: sub.endpoint,
    host: u.host,
    keys: { p256dh, auth },
    ua: shortUa,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    lastStatus: null,
    lastOkAt: null,
    lastError: '',
  };
  pushState.subs.push(rec);
  if (pushState.subs.length > 20) pushState.subs.shift();
  savePushState();
  return rec;
}

function removePushSubscription(endpoint) {
  if (!endpoint) return false;
  const id = hashEndpoint(endpoint);
  const before = pushState.subs.length;
  pushState.subs = pushState.subs.filter((x) => x.id !== id && x.endpoint !== endpoint);
  if (pushState.subs.length !== before) {
    savePushState();
    return true;
  }
  return false;
}

function buildVapidAuthHeader(endpointUrl) {
  const aud = `${endpointUrl.protocol}//${endpointUrl.host}`;
  const exp = Math.floor(Date.now() / 1000) + 12 * 3600;
  const header = b64u(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
  const payload = b64u(JSON.stringify({ aud, exp, sub: VAPID_SUBJECT }));
  const unsigned = `${header}.${payload}`;
  const sig = b64u(crypto.sign('sha256', Buffer.from(unsigned), { key: vapidPrivateKeyObj, dsaEncoding: 'ieee-p1363' }));
  return `vapid t=${unsigned}.${sig}, k=${pushState.vapid.publicKey}`;
}

function encryptWebPushPayload(plaintext, p256dhB64, authB64) {
  const uaPub = Buffer.from(p256dhB64, 'base64url');
  const authSecret = Buffer.from(authB64, 'base64url');
  const asEcdh = crypto.createECDH('prime256v1');
  asEcdh.generateKeys();
  const asPub = asEcdh.getPublicKey();
  const shared = asEcdh.computeSecret(uaPub);

  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0', 'utf8'), uaPub, asPub]);
  const ikm = Buffer.from(crypto.hkdfSync('sha256', shared, authSecret, keyInfo, 32));

  const salt = crypto.randomBytes(16);
  const cek = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0', 'utf8'), 16));
  const nonce = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0', 'utf8'), 12));

  const pt = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), 'utf8');
  const padded = Buffer.concat([pt, Buffer.from([0x02])]);
  const cipher = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const ct = Buffer.concat([cipher.update(padded), cipher.final(), cipher.getAuthTag()]);

  const rs = Buffer.alloc(4);
  rs.writeUInt32BE(Math.max(4096, padded.length + 18), 0);
  return Buffer.concat([salt, rs, Buffer.from([asPub.length]), asPub, ct]);
}

function httpsPostDirect(targetUrl, headers, body, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: targetUrl.hostname,
        port: targetUrl.port || 443,
        path: targetUrl.pathname + targetUrl.search,
        method: 'POST',
        headers,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode || 0, body: Buffer.concat(chunks).toString('utf8').slice(0, 300) }));
      },
    );
    req.on('timeout', () => req.destroy(new Error('ETIMEDOUT')));
    req.on('error', reject);
    req.end(body);
  });
}

function httpsPostViaProxy(targetUrl, headers, body, proxyUrlStr, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    let pu;
    try { pu = new URL(proxyUrlStr); } catch { return reject(new Error('Invalid proxy URL')); }
    const targetPort = Number(targetUrl.port || 443);
    const sock = net.connect({ host: pu.hostname, port: Number(pu.port || 7897) });
    let settled = false;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) { sock.destroy(); reject(err); } else resolve(val);
    };
    const timer = setTimeout(() => done(new Error('PROXY_TIMEOUT')), timeoutMs);
    sock.on('error', (err) => done(err));
    sock.on('connect', () => {
      sock.write(`CONNECT ${targetUrl.hostname}:${targetPort} HTTP/1.1\r\nHost: ${targetUrl.hostname}:${targetPort}\r\n\r\n`);
    });
    let headBuf = Buffer.alloc(0);
    const onData = (chunk) => {
      headBuf = Buffer.concat([headBuf, chunk]);
      const idx = headBuf.indexOf('\r\n\r\n');
      if (idx === -1) return;
      sock.removeListener('data', onData);
      const statusLine = headBuf.subarray(0, idx).toString('utf8').split('\r\n')[0] || '';
      if (!/ 200 /.test(statusLine)) return done(new Error(`Proxy CONNECT failed: ${statusLine}`));
      const tlsSock = tls.connect({ socket: sock, servername: targetUrl.hostname });
      const req = https.request(
        {
          hostname: targetUrl.hostname,
          port: targetPort,
          path: targetUrl.pathname + targetUrl.search,
          method: 'POST',
          headers,
          createConnection: () => tlsSock,
          timeout: timeoutMs,
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => done(null, { status: res.statusCode || 0, body: Buffer.concat(chunks).toString('utf8').slice(0, 300) }));
        },
      );
      req.on('error', (err) => done(err));
      req.end(body);
    };
    sock.on('data', onData);
  });
}

async function sendSingleWebPush(sub, payloadObj, { ttl = 3600, urgency = 'high' } = {}) {
  const targetUrl = isSafePushEndpoint(sub.endpoint);
  if (!targetUrl) return { id: sub.id, host: sub.host, ok: false, status: 0, gone: true, error: '无效订阅地址' };
  const payloadStr = JSON.stringify(payloadObj);
  const encrypted = encryptWebPushPayload(payloadStr, sub.keys.p256dh, sub.keys.auth);
  // Note: intentionally omit optional HTTP `Topic` header because Apple APNs strictly base64url-decodes
  // it and rejects strings of length 1 mod 4 (like 13-char `done-xxxxxxxx`) with 400 BadWebPushTopic!
  // Notification grouping is handled cleanly inside sw.js via payloadObj.tag.
  const headers = {
    Authorization: buildVapidAuthHeader(targetUrl),
    'Content-Encoding': 'aes128gcm',
    'Content-Type': 'application/octet-stream',
    'Content-Length': encrypted.length,
    TTL: String(ttl),
    Urgency: urgency,
  };

  let resp;
  let via = 'direct';
  try {
    resp = await httpsPostDirect(targetUrl, headers, encrypted, 10000);
  } catch (directErr) {
    if (PUSH_PROXY_URL) {
      try {
        resp = await httpsPostViaProxy(targetUrl, headers, encrypted, PUSH_PROXY_URL, 10000);
        via = 'proxy';
      } catch (proxyErr) {
        return {
          id: sub.id,
          host: sub.host,
          ok: false,
          status: 0,
          gone: false,
          error: `网络不可达 (${directErr.message || directErr.code || 'err'})`,
        };
      }
    } else {
      return {
        id: sub.id,
        host: sub.host,
        ok: false,
        status: 0,
        gone: false,
        error: `网络不可达 (${directErr.message || directErr.code || 'err'})`,
      };
    }
  }

  const ok = resp.status >= 200 && resp.status < 300;
  const gone = resp.status === 404 || resp.status === 410;
  return {
    id: sub.id,
    host: sub.host,
    ok,
    status: resp.status,
    gone,
    via,
    error: ok ? '' : (resp.body || `HTTP ${resp.status}`),
  };
}

async function sendPushToTargets(targets, payloadObj) {
  if (!targets.length) return { ok: false, total: 0, delivered: 0, failed: 0, pruned: 0, results: [] };
  const results = await Promise.all(targets.map((sub) => sendSingleWebPush(sub, payloadObj)));
  let delivered = 0;
  let failed = 0;
  let pruned = 0;
  const nowIso = new Date().toISOString();
  const goneIds = new Set();

  for (const r of results) {
    const rec = pushState.subs.find((s) => s.id === r.id);
    if (rec) {
      rec.lastStatus = r.status;
      if (r.ok) {
        rec.lastOkAt = nowIso;
        rec.lastError = '';
      } else {
        rec.lastError = r.error || `HTTP ${r.status}`;
      }
    }
    if (r.ok) delivered++;
    else failed++;
    if (r.gone) { goneIds.add(r.id); pruned++; }
  }
  if (goneIds.size) {
    pushState.subs = pushState.subs.filter((s) => !goneIds.has(s.id));
  }
  pushState.lastEvent = {
    at: nowIso,
    title: payloadObj.title || '',
    body: String(payloadObj.body || '').slice(0, 80),
    delivered,
    failed,
    pruned,
  };
  savePushState();
  console.log(`[push] ${nowIso} title=${JSON.stringify(payloadObj.title || '')} tag=${payloadObj.tag || '-'} delivered=${delivered} failed=${failed}`);
  return { ok: delivered > 0, total: results.length, delivered, failed, pruned, results };
}

function fetchLocalJson(urlPath, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: UPSTREAM_HOST,
        port: UPSTREAM_PORT,
        path: urlPath,
        method: 'GET',
        agent: upstreamAgent,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          if ((res.statusCode || 500) >= 400) return reject(new Error(`HTTP ${res.statusCode}`));
          try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
          catch (err) { reject(err); }
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end();
  });
}

function inspectLastTurnState(convId) {
  const tail = readTranscriptTail(convId, 96 * 1024);
  if (!tail || !tail.entries.length) {
    return { hasTranscript: false, isFinalReply: false, snippet: '', canceled: false, stepIndex: -1, ageSec: 9999 };
  }
  const entries = tail.entries;
  const last = entries[entries.length - 1];
  const ageSec = Math.max(0, Math.round((Date.now() - tail.mtimeMs) / 1000));
  const canceled = /CANCEL/i.test(String(last?.status || ''));

  // Only treat the turn as truly finished when the VERY LAST step (ignoring optional trailing CHECKPOINT)
  // is a completed, tool-free PLANNER_RESPONSE. Never match earlier mid-turn text emitted alongside tools.
  let target = last;
  if (target && target.type === 'CHECKPOINT' && entries.length >= 2) {
    target = entries[entries.length - 2];
  }

  const isFinalReply = Boolean(
    target &&
    target.type === 'PLANNER_RESPONSE' &&
    target.status === 'DONE' &&
    (!Array.isArray(target.tool_calls) || target.tool_calls.length === 0) &&
    !canceled
  );

  if (!isFinalReply) {
    return {
      hasTranscript: true,
      isFinalReply: false,
      snippet: '',
      canceled,
      stepIndex: Number.isFinite(target?.step_index) ? target.step_index : -1,
      ageSec,
    };
  }

  const clean = String(target.content || '')
    .replace(/```[\s\S]*?```/g, '[代码]')
    .replace(/!\[[^\]]*\]\([^)]+\)/g, '[图片]')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/[#>*`_]+/g, '')
    .replace(/\s+/g, ' ')
    .trim();

  return {
    hasTranscript: true,
    isFinalReply: true,
    snippet: clean.slice(0, 72),
    canceled: false,
    stepIndex: Number.isFinite(target.step_index) ? target.step_index : -1,
    ageSec,
  };
}

function countBlockingTasks(act) {
  if (!act || !Array.isArray(act.activeTasks)) return 0;
  const now = Date.now();
  return act.activeTasks.filter((t) => {
    if (t.isDaemon) return false;
    const createdMs = t.createdAt ? Date.parse(t.createdAt) : NaN;
    if (Number.isFinite(createdMs) && now - createdMs > 3 * 3600 * 1000) return false;
    return true;
  }).length;
}

const PUSH_SETTLE_MS = 3500; // Must remain cleanly idle with final reply across 2 consecutive 4s ticks (~4-8s)
const PUSH_FALLBACK_SETTLE_MS = 7000;

let pushWatcherTimer = null;
let watchInFlight = false;
let watcherReady = false;
const prevConvState = new Map();
const prevSubState = new Map();
const pushDedup = new Map();

function canPushDedup(key, cooldownMs = 12000) {
  const now = Date.now();
  const prev = pushDedup.get(key) || 0;
  if (now - prev < cooldownMs) return false;
  pushDedup.set(key, now);
  if (pushDedup.size > 200) {
    for (const [k, ts] of pushDedup.entries()) {
      if (now - ts > 120000) pushDedup.delete(k);
    }
  }
  return true;
}

async function runPushWatchTick() {
  if (watchInFlight || !pushState.subs.length) return;
  watchInFlight = true;
  try {
    const data = await fetchLocalJson('/api/conversations', 4500);
    const list = Array.isArray(data?.conversations) ? data.conversations : [];
    const idsHint = list.slice(0, 20).map((c) => c.id);
    const overview = getActiveOverview(idsHint);
    const childIdSet = new Set(overview.childIds || []);
    const now = Date.now();

    if (!watcherReady) {
      for (const c of list) {
        const sc = Number(c.stepCount || 0);
        const curStatus = String(c.status || '');
        const act = overview.byParent[c.id] || null;
        const turn = inspectLastTurnState(c.id);
        const effRun = /RUNNING/i.test(curStatus) || (act?.runningSubagentCount || 0) > 0 || countBlockingTasks(act) > 0 || Boolean(act?.liveStep?.active);
        prevConvState.set(c.id, {
          status: curStatus,
          effectiveRunning: effRun,
          waiting: Number(c.waiting || 0),
          stepCount: sc,
          lastNotifiedApiStepCount: sc,
          lastNotifiedTranscriptStep: turn.stepIndex,
          sawActivitySinceNotify: effRun,
          settledSince: 0,
          settledStepIndex: -1,
          title: String(c.title || 'Antigravity'),
        });
      }
      for (const s of (overview.runningSubagents || [])) {
        prevSubState.set(s.id, { role: s.role, parentId: s.parentId, typeName: s.typeName });
      }
      watcherReady = true;
      return;
    }

    const notifySubagents = Boolean(pushState.prefs?.notifySubagents);
    const toSend = [];
    for (const c of list) {
      const id = c.id;
      if (childIdSet.has(id) || isSubagentTranscript(id)) continue; // Subagents ("小会话") are handled strictly via section 4 (opt-in)

      const curStatus = String(c.status || '');
      const curWaiting = Number(c.waiting || 0);
      const curSteps = Number(c.stepCount || 0);
      const title = String(c.title || 'Antigravity 对话');
      const nowRunning = /RUNNING/i.test(curStatus);
      const nowError = /ERROR|FAIL/i.test(curStatus);
      const prev = prevConvState.get(id);

      // Pull full activity for tracked or active conversations so running subagents/bg tasks are never missed
      let act = overview.byParent[id] || null;
      const potentialCandidate = Boolean(
        prev && (prev.effectiveRunning || prev.sawActivitySinceNotify || curSteps > prev.stepCount || nowRunning)
      );
      if (!act && potentialCandidate) {
        act = parseConversationActivity(id);
      }

      const blockingTaskCount = countBlockingTasks(act);
      const runningSubagentCount = act?.runningSubagentCount || 0;
      const effectiveRunning = nowRunning || runningSubagentCount > 0 || blockingTaskCount > 0 || Boolean(act?.liveStep?.active);

      if (!prev) {
        const turn = inspectLastTurnState(id);
        prevConvState.set(id, {
          status: curStatus,
          effectiveRunning,
          waiting: curWaiting,
          stepCount: curSteps,
          lastNotifiedApiStepCount: curSteps,
          lastNotifiedTranscriptStep: turn.stepIndex,
          sawActivitySinceNotify: effectiveRunning,
          settledSince: 0,
          settledStepIndex: -1,
          title,
        });
        continue;
      }

      let lastNotifiedApiStepCount = prev.lastNotifiedApiStepCount;
      let lastNotifiedTranscriptStep = prev.lastNotifiedTranscriptStep;
      let sawActivitySinceNotify = prev.sawActivitySinceNotify;
      let settledSince = prev.settledSince;
      let settledStepIndex = prev.settledStepIndex;

      // 1. Approval / AskQuestion needed (notify immediately, zero settle delay)
      if (curWaiting > prev.waiting) {
        settledSince = 0;
        settledStepIndex = -1;
        sawActivitySinceNotify = true;
        if (canPushDedup(`wait:${id}:${curWaiting}`, 10000)) {
          toSend.push({
            title: '需要你的确认',
            body: `${title} · 有 ${curWaiting} 项待审批或提问`,
            url: `/#${id}`,
            tag: `wait-${id.slice(0, 8)}`,
          });
        }
      }

      // 2. Error (notify immediately)
      if (!/ERROR|FAIL/i.test(prev.status) && nowError) {
        settledSince = 0;
        settledStepIndex = -1;
        sawActivitySinceNotify = false;
        if (canPushDedup(`err:${id}`, 20000)) {
          toSend.push({
            title: '任务出现异常',
            body: title,
            url: `/#${id}`,
            tag: `err-${id.slice(0, 8)}`,
          });
        }
      }

      // 3. Track active work & settled turn completion
      if (effectiveRunning || curWaiting > 0) {
        sawActivitySinceNotify = true;
        settledSince = 0;
        settledStepIndex = -1;
      } else if (!nowError) {
        if (curSteps > prev.stepCount) sawActivitySinceNotify = true;

        if (sawActivitySinceNotify) {
          const turn = inspectLastTurnState(id);
          if (turn.canceled) {
            sawActivitySinceNotify = false;
            settledSince = 0;
            settledStepIndex = -1;
            lastNotifiedApiStepCount = Math.max(lastNotifiedApiStepCount, curSteps);
            if (turn.stepIndex >= 0) lastNotifiedTranscriptStep = Math.max(lastNotifiedTranscriptStep, turn.stepIndex);
          } else if (turn.hasTranscript) {
            const ready = turn.isFinalReply && turn.stepIndex > lastNotifiedTranscriptStep;
            if (!ready) {
              // Still mid-turn (tool call / tool result / streaming / system wakeup) — do NOT settle
              settledSince = 0;
              settledStepIndex = -1;
            } else {
              if (!settledSince || settledStepIndex !== turn.stepIndex) {
                settledSince = now;
                settledStepIndex = turn.stepIndex;
              } else if (now - settledSince >= PUSH_SETTLE_MS) {
                lastNotifiedTranscriptStep = turn.stepIndex;
                lastNotifiedApiStepCount = Math.max(lastNotifiedApiStepCount, curSteps);
                sawActivitySinceNotify = false;
                settledSince = 0;
                settledStepIndex = -1;
                if (canPushDedup(`done:${id}:${turn.stepIndex}`, 15000)) {
                  toSend.push({
                    title: '任务已完成',
                    body: turn.snippet ? `${title}：${turn.snippet}` : `${title} 已完成回复`,
                    url: `/#${id}`,
                    tag: `done-${id.slice(0, 8)}`,
                  });
                }
              }
            }
          } else if (curSteps > lastNotifiedApiStepCount) {
            // Fallback when transcript.jsonl is absent: require longer settle across ticks
            if (!settledSince || settledStepIndex !== curSteps) {
              settledSince = now;
              settledStepIndex = curSteps;
            } else if (now - settledSince >= PUSH_FALLBACK_SETTLE_MS) {
              lastNotifiedApiStepCount = curSteps;
              sawActivitySinceNotify = false;
              settledSince = 0;
              settledStepIndex = -1;
              if (canPushDedup(`done:${id}:${curSteps}`, 15000)) {
                toSend.push({
                  title: '任务已完成',
                  body: `${title} 已完成回复`,
                  url: `/#${id}`,
                  tag: `done-${id.slice(0, 8)}`,
                });
              }
            }
          } else {
            settledSince = 0;
            settledStepIndex = -1;
          }
        }
      }

      prevConvState.set(id, {
        status: curStatus,
        effectiveRunning,
        waiting: curWaiting,
        stepCount: curSteps,
        lastNotifiedApiStepCount,
        lastNotifiedTranscriptStep,
        sawActivitySinceNotify,
        settledSince,
        settledStepIndex,
        title,
      });
    }

    // 4. Subagent transitions (opt-in via Settings -> notifySubagents, default false to avoid spam)
    const curRunSubs = new Map();
    for (const s of (overview.runningSubagents || [])) {
      curRunSubs.set(s.id, { role: s.role, parentId: s.parentId, typeName: s.typeName });
    }
    for (const [subId, meta] of prevSubState.entries()) {
      if (!curRunSubs.has(subId)) {
        if (notifySubagents) {
          const st = summarizeSubagentState(subId, { id: subId, ...meta, killed: false, repliedAt: null, createdAt: '' });
          if (st.status === 'done' && canPushDedup(`sub:${subId}`, 20000)) {
            toSend.push({
              title: '子代理已完成',
              body: `${meta.role || '子代理'}${st.lastAction ? '：' + st.lastAction.slice(0, 65) : ' 已完成任务'}`,
              url: meta.parentId ? `/#${meta.parentId}` : '/',
              tag: `sub-${subId.slice(0, 8)}`,
            });
          }
        }
        prevSubState.delete(subId);
      }
    }
    for (const [subId, meta] of curRunSubs.entries()) {
      prevSubState.set(subId, meta);
    }

    for (const evt of toSend) {
      await sendPushToTargets(pushState.subs.slice(), evt);
    }
  } catch {
    // Upstream temporarily unavailable; retry next tick quietly
  } finally {
    watchInFlight = false;
  }
}

function ensurePushWatcher() {
  if (pushWatcherTimer) return;
  pushWatcherTimer = setInterval(() => {
    runPushWatchTick().catch(() => {});
  }, 4000);
  pushWatcherTimer.unref?.();
  runPushWatchTick().catch(() => {});
}

/* ---------- Workspace Artifacts, File Tree, Git Diff & Customization Catalog (Read-Only, Documented) ---------- */
const GIT_BIN = ['/usr/bin/git', '/opt/homebrew/bin/git', path.join(HOME_DIR, 'homebrew', 'bin', 'git')].find((p) => fs.existsSync(p)) || 'git';
const TREE_SKIP = new Set(['.git', 'node_modules', '__pycache__', '.venv', 'venv', '.next', '.nuxt', '.cache', '.DS_Store', 'dist', 'build', 'target']);

function resolveSafeDir(rawDir = '', projectName = '') {
  const candidates = [];
  let d = String(rawDir || '').trim();
  if (d) {
    if (d.startsWith('file://')) {
      try { d = fileURLToPath(d); } catch { d = decodeURIComponent(d.replace(/^file:\/\//, '')); }
    } else {
      try { d = decodeURIComponent(d); } catch {}
    }
    if (d.startsWith('~/')) d = path.join(HOME_DIR, d.slice(2));
    if (path.isAbsolute(d)) candidates.push(d);
  }
  const pName = String(projectName || '').trim();
  if (pName && !pName.includes('..') && !pName.includes('/') && !pName.includes('\\') && pName !== 'Outside of Project' && pName !== 'CLI Project') {
    candidates.push(path.join(HOME_DIR, 'Projects', pName));
    candidates.push(path.join(HOME_DIR, 'Documents', pName));
  }
  for (const cand of candidates) {
    const resolved = path.resolve(cand);
    if (resolved !== HOME_DIR && !resolved.startsWith(HOME_DIR + path.sep)) continue;
    if (isBlockedPath(resolved)) continue;
    try {
      const real = fs.realpathSync(resolved);
      if (real !== HOME_DIR && !real.startsWith(HOME_DIR + path.sep)) continue;
      if (isBlockedPath(real)) continue;
      if (fs.statSync(real).isDirectory()) return { dir: real };
    } catch {}
  }
  return { error: '该会话未关联可访问的本地项目目录（或受 macOS 隐私权限限制）', code: 404 };
}

function listConversationArtifacts(convId) {
  if (!UUID_RE.test(String(convId || ''))) return { error: '无效的会话 ID', code: 400 };
  const base = path.join(BRAIN_DIR, convId);
  if (!fs.existsSync(base)) return { convId, items: [] };
  const items = [];
  const skipDirs = new Set(['.system_generated', 'browser_sandbox']);

  const walk = (dir, relBase, depth, groupLabel) => {
    if (depth > 3 || items.length >= 160) return;
    let ents;
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of ents) {
      if (items.length >= 160) break;
      if (ent.name === '.DS_Store') continue;
      if (depth === 0 && skipDirs.has(ent.name)) continue;
      const full = path.join(dir, ent.name);
      if (isBlockedPath(full)) continue;
      const rel = relBase ? `${relBase}/${ent.name}` : ent.name;
      if (ent.isDirectory()) {
        const grp = depth === 0
          ? (ent.name === '.user_uploaded' ? '我的上传' : ent.name === 'browser_evidence' ? '浏览器截图' : ent.name === 'scratch' ? '草稿脚本' : ent.name)
          : groupLabel;
        walk(full, rel, depth + 1, grp);
      } else if (ent.isFile()) {
        let st;
        try { st = fs.statSync(full); } catch { continue; }
        const ext = path.extname(ent.name).toLowerCase();
        const kind = IMAGE_MIME[ext] ? 'image' : VIDEO_MIME[ext] ? 'video' : AUDIO_MIME[ext] ? 'audio' : PDF_MIME[ext] ? 'pdf' : (ext === '.md' || ext === '.markdown' ? 'markdown' : 'file');
        const enc = encodeURIComponent(full);
        items.push({
          name: ent.name,
          relPath: rel,
          path: full,
          size: st.size,
          mtimeMs: st.mtimeMs,
          updatedAt: st.mtime.toISOString(),
          ext,
          kind,
          group: groupLabel || (kind === 'image' ? '生成图片' : kind === 'markdown' ? '文档产物' : '产物文件'),
          rawUrl: `/_files/raw?uri=${enc}`,
          downloadUrl: `/_files/raw?uri=${enc}&download=1`,
        });
      }
    }
  };
  walk(base, '', 0, '');
  items.sort((a, b) => b.mtimeMs - a.mtimeMs);
  return { convId, items: items.slice(0, 120) };
}

function listWorkspaceTree(rootDir, rel = '') {
  const cleanRel = String(rel || '').replace(/^\/+|\/+$/g, '');
  const target = cleanRel ? path.resolve(rootDir, cleanRel) : rootDir;
  if (target !== rootDir && !target.startsWith(rootDir + path.sep)) {
    return { error: '路径越界', code: 403 };
  }
  let realTarget;
  try { realTarget = fs.realpathSync(target); } catch { return { error: '目录不存在', code: 404 }; }
  if (realTarget !== rootDir && !realTarget.startsWith(rootDir + path.sep)) {
    return { error: '符号链接超出工作区', code: 403 };
  }
  if (isBlockedPath(realTarget)) return { error: '禁止访问敏感目录', code: 403 };
  let ents;
  try { ents = fs.readdirSync(realTarget, { withFileTypes: true }); } catch (err) {
    return { error: err.code === 'EACCES' || err.code === 'EPERM' ? 'macOS 系统隐私权限限制，无法列出该目录' : err.message, code: 403 };
  }
  const entries = [];
  for (const ent of ents) {
    if (TREE_SKIP.has(ent.name)) continue;
    const full = path.join(realTarget, ent.name);
    if (isBlockedPath(full)) continue;
    const isDir = ent.isDirectory();
    const isFile = ent.isFile();
    if (!isDir && !isFile) continue;
    let size = 0;
    let mtime = '';
    try {
      const st = fs.statSync(full);
      size = st.size;
      mtime = st.mtime.toISOString();
    } catch { continue; }
    entries.push({
      name: ent.name,
      relPath: cleanRel ? `${cleanRel}/${ent.name}` : ent.name,
      path: full,
      isDir,
      size,
      ext: isDir ? '' : path.extname(ent.name).toLowerCase(),
      mtime,
    });
  }
  entries.sort((a, b) => (a.isDir !== b.isDir ? (a.isDir ? -1 : 1) : a.name.localeCompare(b.name)));
  const parentRel = cleanRel.includes('/') ? cleanRel.slice(0, cleanRel.lastIndexOf('/')) : (cleanRel ? '' : null);
  return { root: rootDir, rootName: path.basename(rootDir), rel: cleanRel, parentRel, entries: entries.slice(0, 260) };
}

const HOME_SKIP_DIRS = new Set(['Library', 'Applications', 'Movies', 'Music', 'Pictures', 'Public', 'Downloads', 'Trash', 'homebrew', 'miniconda3', 'anaconda3', 'opt']);
const MKDIR_BLOCKED_PREFIXES = [
  path.join(HOME_DIR, 'Library'),
  path.join(HOME_DIR, '.gemini', 'antigravity', 'daemon'),
  path.join(HOME_DIR, '.gemini', 'config'),
  path.join(HOME_DIR, '.antigravity-remote-auth'),
];

function displayHomePath(absPath) {
  if (absPath === HOME_DIR) return '~';
  if (absPath.startsWith(HOME_DIR + path.sep)) return '~/' + absPath.slice(HOME_DIR.length + 1);
  return absPath;
}

function getSafeBrowseRoots() {
  const scratchDir = path.join(HOME_DIR, '.gemini', 'antigravity', 'scratch');
  try { fs.mkdirSync(scratchDir, { recursive: true }); } catch {}
  const candidates = [
    { label: 'Projects', path: path.join(HOME_DIR, 'Projects') },
    { label: '草稿目录', path: scratchDir },
    { label: 'Documents', path: path.join(HOME_DIR, 'Documents') },
    { label: 'Desktop', path: path.join(HOME_DIR, 'Desktop') },
    { label: '主目录 (~)', path: HOME_DIR },
  ];
  const roots = [];
  for (const c of candidates) {
    try {
      const real = fs.realpathSync(c.path);
      if (fs.statSync(real).isDirectory() && !isBlockedPath(real)) {
        roots.push({ label: c.label, path: real, displayPath: displayHomePath(real) });
      }
    } catch {}
  }
  return roots;
}

function listBrowseDirs(rawBase = '') {
  const roots = getSafeBrowseRoots();
  let target = String(rawBase || '').trim();
  if (!target) {
    target = roots[0]?.path || HOME_DIR;
  } else {
    if (target.startsWith('file://')) {
      try { target = fileURLToPath(target); } catch { target = decodeURIComponent(target.replace(/^file:\/\//, '')); }
    }
    if (target === '~') target = HOME_DIR;
    else if (target.startsWith('~/')) target = path.join(HOME_DIR, target.slice(2));
  }
  if (!path.isAbsolute(target)) return { error: '仅支持绝对路径', code: 400 };
  const resolved = path.resolve(target);
  if (resolved !== HOME_DIR && !resolved.startsWith(HOME_DIR + path.sep)) {
    return { error: '仅允许浏览当前用户目录下的文件夹', code: 403 };
  }
  if (isBlockedPath(resolved)) return { error: '禁止访问敏感目录', code: 403 };
  let real;
  try { real = fs.realpathSync(resolved); } catch { return { error: '目录不存在', code: 404 }; }
  if (real !== HOME_DIR && !real.startsWith(HOME_DIR + path.sep)) {
    return { error: '符号链接超出用户目录', code: 403 };
  }
  if (isBlockedPath(real)) return { error: '禁止访问敏感目录', code: 403 };
  let st;
  try { st = fs.statSync(real); } catch { return { error: '无法读取目录信息', code: 404 }; }
  if (!st.isDirectory()) return { error: '目标不是文件夹', code: 400 };

  let ents;
  try {
    ents = fs.readdirSync(real, { withFileTypes: true });
  } catch (err) {
    return { error: err.code === 'EACCES' || err.code === 'EPERM' ? 'macOS 系统隐私权限限制，无法列出该目录' : err.message, code: 403 };
  }
  const atHome = real === HOME_DIR;
  const dirs = [];
  for (const ent of ents) {
    if (!ent.isDirectory()) continue;
    if (ent.name.startsWith('.') || TREE_SKIP.has(ent.name)) continue;
    if (atHome && HOME_SKIP_DIRS.has(ent.name)) continue;
    const full = path.join(real, ent.name);
    if (isBlockedPath(full)) continue;
    let isGit = false;
    try { isGit = fs.existsSync(path.join(full, '.git')); } catch {}
    dirs.push({ name: ent.name, path: full, displayPath: displayHomePath(full), isGit });
  }
  dirs.sort((a, b) => a.name.localeCompare(b.name));
  const parent = real !== HOME_DIR ? path.dirname(real) : null;
  const safeParent = parent && (parent === HOME_DIR || parent.startsWith(HOME_DIR + path.sep)) && !isBlockedPath(parent) ? parent : null;
  return {
    roots,
    current: real,
    displayPath: displayHomePath(real),
    parent: safeParent,
    dirs: dirs.slice(0, 200),
  };
}

function createSafeDir(rawParent, rawName) {
  let parent = String(rawParent || '').trim();
  if (!parent) parent = path.join(HOME_DIR, '.gemini', 'antigravity', 'scratch');
  if (parent === '~') parent = HOME_DIR;
  else if (parent.startsWith('~/')) parent = path.join(HOME_DIR, parent.slice(2));
  if (!path.isAbsolute(parent)) return { error: '父目录路径无效', code: 400 };
  const resolvedParent = path.resolve(parent);
  if (resolvedParent !== HOME_DIR && !resolvedParent.startsWith(HOME_DIR + path.sep)) {
    return { error: '仅允许在当前用户目录下创建文件夹', code: 403 };
  }
  if (isBlockedPath(resolvedParent) || MKDIR_BLOCKED_PREFIXES.some((p) => resolvedParent === p || resolvedParent.startsWith(p + path.sep))) {
    return { error: '不允许在该受保护目录中新建文件夹', code: 403 };
  }
  let realParent;
  try { realParent = fs.realpathSync(resolvedParent); } catch { return { error: '父目录不存在', code: 404 }; }
  if (realParent !== HOME_DIR && !realParent.startsWith(HOME_DIR + path.sep)) {
    return { error: '父目录越界', code: 403 };
  }
  if (isBlockedPath(realParent) || MKDIR_BLOCKED_PREFIXES.some((p) => realParent === p || realParent.startsWith(p + path.sep))) {
    return { error: '不允许在该受保护目录中新建文件夹', code: 403 };
  }

  const name = String(rawName || '').trim();
  if (!name || name.length > 80) return { error: '文件夹名称长度需在 1–80 字符之间', code: 400 };
  if (name === '.' || name === '..' || name.startsWith('.') || /[\/\\:*?"<>|\0]/.test(name)) {
    return { error: '文件夹名称不能包含路径分隔符、特殊符号或以点开头', code: 400 };
  }
  const target = path.join(realParent, name);
  if (path.dirname(target) !== realParent || isBlockedPath(target)) {
    return { error: '非法文件夹名称', code: 400 };
  }
  try {
    if (fs.existsSync(target)) {
      const st = fs.statSync(target);
      if (st.isDirectory()) {
        const realTarget = fs.realpathSync(target);
        return { ok: true, existed: true, path: realTarget, name, displayPath: displayHomePath(realTarget) };
      }
      return { error: '同名文件已存在', code: 409 };
    }
    fs.mkdirSync(target);
    const realTarget = fs.realpathSync(target);
    return { ok: true, existed: false, path: realTarget, name, displayPath: displayHomePath(realTarget) };
  } catch (err) {
    const msg = err.code === 'EACCES' || err.code === 'EPERM' ? 'macOS 权限限制，无法在该目录新建文件夹' : err.message;
    return { error: msg, code: 403 };
  }
}

function searchWorkspaceFiles(rootDir, q = '', limit = 35) {
  const needle = String(q || '').trim().toLowerCase();
  const queue = [{ dir: rootDir, rel: '' }];
  const matches = [];
  let visitedDirs = 0;
  while (queue.length && visitedDirs < 600 && matches.length < limit) {
    const cur = queue.shift();
    visitedDirs++;
    let ents;
    try { ents = fs.readdirSync(cur.dir, { withFileTypes: true }); } catch { continue; }
    for (const ent of ents) {
      if (TREE_SKIP.has(ent.name)) continue;
      const full = path.join(cur.dir, ent.name);
      if (isBlockedPath(full)) continue;
      const rel = cur.rel ? `${cur.rel}/${ent.name}` : ent.name;
      if (ent.isDirectory()) {
        if (queue.length < 700) queue.push({ dir: full, rel });
      } else if (ent.isFile()) {
        if (!needle || rel.toLowerCase().includes(needle)) {
          matches.push({ name: ent.name, relPath: rel, path: full });
          if (matches.length >= limit) break;
        }
      }
    }
  }
  return { root: rootDir, rootName: path.basename(rootDir), items: matches };
}

function runGitSafe(rootDir, args) {
  return execFileSync(GIT_BIN, ['-c', 'core.quotepath=false', '-C', rootDir, ...args], {
    encoding: 'utf8',
    timeout: 5000,
    maxBuffer: 2 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function getWorkspaceGitStatus(rootDir) {
  try {
    const top = runGitSafe(rootDir, ['rev-parse', '--show-toplevel']).trim();
    const realTop = fs.realpathSync(top);
    if (realTop !== HOME_DIR && !realTop.startsWith(HOME_DIR + path.sep)) return { isGit: false, root: rootDir, files: [] };
    if (isBlockedPath(realTop)) return { isGit: false, root: rootDir, files: [] };
    let branch = '';
    try { branch = runGitSafe(realTop, ['branch', '--show-current']).trim(); } catch {}
    if (!branch) {
      try { branch = runGitSafe(realTop, ['rev-parse', '--short', 'HEAD']).trim(); } catch {}
    }
    const porcelain = runGitSafe(realTop, ['status', '--porcelain=v1', '-uall']);
    const statMap = new Map();
    const parseNumstat = (raw) => {
      for (const ln of raw.split('\n')) {
        if (!ln) continue;
        const parts = ln.split('\t');
        if (parts.length < 3) continue;
        const a = parts[0] === '-' ? 0 : Number(parts[0]) || 0;
        const d = parts[1] === '-' ? 0 : Number(parts[1]) || 0;
        const fp = parts.slice(2).join('\t');
        const prev = statMap.get(fp) || { added: 0, deleted: 0 };
        statMap.set(fp, { added: prev.added + a, deleted: prev.deleted + d });
      }
    };
    try { parseNumstat(runGitSafe(realTop, ['diff', '--numstat'])); } catch {}
    try { parseNumstat(runGitSafe(realTop, ['diff', '--cached', '--numstat'])); } catch {}

    const files = [];
    for (const ln of porcelain.split('\n')) {
      if (ln.length < 4) continue;
      const xy = ln.slice(0, 2);
      let fp = ln.slice(3).trim();
      if (fp.includes(' -> ')) fp = fp.split(' -> ').pop().trim();
      if (fp.startsWith('"') && fp.endsWith('"')) fp = fp.slice(1, -1);
      const abs = path.resolve(realTop, fp);
      if (!abs.startsWith(realTop + path.sep) || isBlockedPath(abs)) continue;
      const ns = statMap.get(fp) || { added: 0, deleted: 0 };
      const untracked = xy === '??';
      const staged = xy[0] !== ' ' && xy[0] !== '?';
      files.push({
        status: untracked ? 'A' : (xy.includes('D') ? 'D' : xy.includes('R') ? 'R' : (xy.includes('A') ? 'A' : 'M')),
        rawStatus: xy,
        path: fp,
        absPath: abs,
        added: ns.added,
        deleted: ns.deleted,
        untracked,
        staged,
      });
      if (files.length >= 150) break;
    }
    return { isGit: true, root: realTop, rootName: path.basename(realTop), branch, files };
  } catch {
    return { isGit: false, root: rootDir, rootName: path.basename(rootDir), branch: '', files: [] };
  }
}

function getWorkspaceFileDiff(rootDir, relFile) {
  const st = getWorkspaceGitStatus(rootDir);
  if (!st.isGit) return { error: '当前项目不是 Git 仓库', code: 400 };
  const cleanFile = String(relFile || '').trim();
  const abs = path.resolve(st.root, cleanFile);
  if (!abs.startsWith(st.root + path.sep) || isBlockedPath(abs)) {
    return { error: '不允许查看该路径的变更', code: 403 };
  }
  let diff = '';
  try { diff += runGitSafe(st.root, ['diff', '--', cleanFile]); } catch {}
  try {
    const cached = runGitSafe(st.root, ['diff', '--cached', '--', cleanFile]);
    if (cached) diff = diff ? `${diff}\n${cached}` : cached;
  } catch {}
  if (!diff.trim() && fs.existsSync(abs)) {
    try {
      const fstat = fs.statSync(abs);
      if (fstat.isFile()) {
        const fd = fs.openSync(abs, 'r');
        const len = Math.min(fstat.size, 120 * 1024);
        const buf = Buffer.alloc(len);
        try { fs.readSync(fd, buf, 0, len, 0); } finally { fs.closeSync(fd); }
        if (buf.includes(0)) {
          diff = `Binary file (${cleanFile}, ${Math.max(1, Math.round(fstat.size / 1024))} KB)`;
        } else {
          const lines = buf.toString('utf8').split('\n');
          diff = `--- /dev/null\n+++ b/${cleanFile}\n@@ -0,0 +1,${lines.length} @@\n` + lines.map((l) => '+' + l).join('\n');
        }
      }
    } catch {}
  }
  const maxChars = 160 * 1024;
  const truncated = diff.length > maxChars;
  return { file: cleanFile, absPath: abs, diff: truncated ? diff.slice(0, maxChars) : diff, truncated };
}

let catalogCache = { ts: 0, data: null };
function readSkillFrontmatter(skillMdPath) {
  try {
    const raw = fs.readFileSync(skillMdPath, 'utf8').slice(0, 4096);
    const fm = raw.match(/^---\s*\n([\s\S]*?)\n---/);
    if (!fm) return {};
    const nameM = fm[1].match(/^name:\s*(.+)$/m);
    const descM = fm[1].match(/^description:\s*(.+)$/m);
    const clean = (v) => String(v || '').trim().replace(/^["']|["']$/g, '');
    return { name: clean(nameM?.[1]), description: clean(descM?.[1]) };
  } catch {
    return {};
  }
}

function getLocalCatalog() {
  if (catalogCache.data && Date.now() - catalogCache.ts < 60000) return catalogCache.data;
  const slashCommands = [
    { cmd: '/plan', desc: '先梳理分步方案，再动手执行' },
    { cmd: '/grill-me', desc: '通过交互式追问把设计决策对齐清楚' },
    { cmd: '/boost', desc: '深度思考、多视角规划与严格验证' },
    { cmd: '/goal', desc: '长任务彻底推进，未达成目标不停手' },
    { cmd: '/teamwork', desc: '拆给多 Agent 协作并行完成大项目' },
    { cmd: '/browser', desc: '在内置浏览器中打开、操作或巡检网页' },
    { cmd: '/schedule', desc: '设置一次性定时或周期性后台任务' },
    { cmd: '/compact', desc: '压缩总结当前长对话，释放上下文窗口' },
    { cmd: '/learn', desc: '将本次纠偏或经验沉淀为长期规则' },
  ];

  const skills = [];
  const seenSkills = new Set();
  const addSkillDir = (dir, source) => {
    if (!fs.existsSync(dir)) return;
    let ents;
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of ents) {
      if (!ent.isDirectory()) continue;
      const mdPath = path.join(dir, ent.name, 'SKILL.md');
      if (!fs.existsSync(mdPath)) continue;
      const meta = readSkillFrontmatter(mdPath);
      const name = meta.name || ent.name;
      if (seenSkills.has(name)) continue;
      seenSkills.add(name);
      skills.push({ name, description: (meta.description || '').slice(0, 140), source });
    }
  };
  addSkillDir(path.join(HOME_DIR, '.gemini', 'config', 'skills'), '用户');
  const plugins = [];
  const pluginsDir = path.join(HOME_DIR, '.gemini', 'config', 'plugins');
  if (fs.existsSync(pluginsDir)) {
    try {
      for (const ent of fs.readdirSync(pluginsDir, { withFileTypes: true })) {
        if (!ent.isDirectory()) continue;
        plugins.push(ent.name);
        addSkillDir(path.join(pluginsDir, ent.name, 'skills'), `插件:${ent.name}`);
      }
    } catch {}
  }

  const rules = [];
  for (const rdir of [path.join(HOME_DIR, '.gemini', 'config', 'rules'), path.join(HOME_DIR, '.gemini', 'antigravity', 'rules')]) {
    if (!fs.existsSync(rdir)) continue;
    try {
      for (const ent of fs.readdirSync(rdir, { withFileTypes: true })) {
        if (ent.isFile() && ent.name.endsWith('.md')) rules.push(ent.name);
      }
    } catch {}
  }

  // Only list MCP server folder names & tool counts from ~/.gemini/antigravity/mcp/ (zero credentials!)
  const mcpServers = [];
  const mcpDir = path.join(HOME_DIR, '.gemini', 'antigravity', 'mcp');
  if (fs.existsSync(mcpDir)) {
    try {
      for (const ent of fs.readdirSync(mcpDir, { withFileTypes: true })) {
        if (!ent.isDirectory()) continue;
        let toolCount = 0;
        try {
          toolCount = fs.readdirSync(path.join(mcpDir, ent.name)).filter((f) => f.endsWith('.json')).length;
        } catch {}
        mcpServers.push({ name: ent.name, toolCount });
      }
    } catch {}
  }

  const data = { slashCommands, skills, plugins, rules, mcpServers };
  catalogCache = { ts: Date.now(), data };
  return data;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', 'http://localhost');
  const pathname = url.pathname;
  const ip = clientIp(req);

  if (pathname === '/_auth/health' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    return res.end(JSON.stringify({ ok: true }));
  }

  if (pathname === '/_auth/login' && req.method === 'POST') {
    if (isLocked(ip)) {
      res.writeHead(429, { 'Content-Type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ error: '尝试次数过多，请 5 分钟后再试' }));
    }
    try {
      const raw = await readBody(req);
      const { passcode } = JSON.parse(raw || '{}');
      if (!safeEqual(String(passcode || '').trim(), authCfg.passcode)) {
        recordFailure(ip);
        res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8' });
        return res.end(JSON.stringify({ error: '访问口令不正确' }));
      }
      clearFailure(ip);
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Set-Cookie': makeCookieHeader(req, makeSessionValue(), COOKIE_TTL_SEC),
      });
      return res.end(JSON.stringify({ ok: true }));
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ error: '请求格式错误' }));
    }
  }

  if (pathname === '/_auth/logout' && req.method === 'POST') {
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Set-Cookie': makeCookieHeader(req, '', 0),
    });
    return res.end(JSON.stringify({ ok: true }));
  }

  const magicKey = url.searchParams.get('k');
  if (pathname === '/' && magicKey) {
    if (isLocked(ip)) {
      res.writeHead(429, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Too many attempts. Try again in 5 minutes.');
    }
    if (safeEqual(magicKey.trim(), authCfg.passcode)) {
      clearFailure(ip);
      res.writeHead(302, {
        Location: '/',
        'Set-Cookie': makeCookieHeader(req, makeSessionValue(), COOKIE_TTL_SEC),
      });
      return res.end();
    }
    recordFailure(ip);
  }

  if ((req.method === 'GET' || req.method === 'HEAD') && isPublicStaticAsset(pathname)) {
    return proxyRequest(req, res, pathname);
  }

  const cookies = parseCookies(req.headers.cookie);
  if (verifySessionValue(cookies[COOKIE_NAME])) {
    // Authenticated safe local file preview endpoints (images, video, audio, PDF, archives, code, markdown & download)
    if (pathname === '/_files/read' && req.method === 'GET') {
      const uri = url.searchParams.get('uri') || '';
      const info = resolveSafeLocalFile(uri);
      if (info.error) return sendCompressedJson(req, res, info.code || 400, info);
      const ext = path.extname(info.filePath).toLowerCase();
      const name = path.basename(info.filePath);
      const encPath = encodeURIComponent(info.filePath);
      const rawUrl = `/_files/raw?uri=${encPath}`;
      const downloadUrl = `/_files/raw?uri=${encPath}&download=1`;

      if (IMAGE_MIME[ext]) {
        return sendCompressedJson(req, res, 200, {
          name, path: info.filePath, size: info.size, ext,
          kind: 'image', mimeType: IMAGE_MIME[ext], rawUrl, downloadUrl,
        });
      }
      if (VIDEO_MIME[ext]) {
        return sendCompressedJson(req, res, 200, {
          name, path: info.filePath, size: info.size, ext,
          kind: 'video', mimeType: VIDEO_MIME[ext], rawUrl, downloadUrl,
        });
      }
      if (AUDIO_MIME[ext]) {
        return sendCompressedJson(req, res, 200, {
          name, path: info.filePath, size: info.size, ext,
          kind: 'audio', mimeType: AUDIO_MIME[ext], rawUrl, downloadUrl,
        });
      }
      if (PDF_MIME[ext]) {
        return sendCompressedJson(req, res, 200, {
          name, path: info.filePath, size: info.size, ext,
          kind: 'pdf', mimeType: PDF_MIME[ext], rawUrl, downloadUrl,
        });
      }
      if (ARCHIVE_EXT.has(ext)) {
        const zipInfo = listZipEntries(info.filePath, info.size);
        return sendCompressedJson(req, res, 200, {
          name, path: info.filePath, size: info.size, ext,
          kind: 'archive', mimeType: EXTRA_MIME[ext] || 'application/zip',
          downloadUrl,
          entries: zipInfo ? zipInfo.entries : [],
          totalEntries: zipInfo ? zipInfo.totalEntries : 0,
        });
      }
      const maxBytes = 200 * 1024;
      try {
        const fd = fs.openSync(info.filePath, 'r');
        let buf;
        try {
          const len = Math.min(info.size, maxBytes);
          buf = Buffer.alloc(len);
          fs.readSync(fd, buf, 0, len, 0);
        } finally {
          fs.closeSync(fd);
        }
        const isBinary = buf.includes(0);
        return sendCompressedJson(req, res, 200, {
          name,
          path: info.filePath,
          size: info.size,
          ext,
          truncated: info.size > maxBytes,
          kind: isBinary ? 'binary' : (ext === '.md' || ext === '.markdown' ? 'markdown' : 'text'),
          mimeType: EXTRA_MIME[ext] || (isBinary ? 'application/octet-stream' : 'text/plain; charset=utf-8'),
          downloadUrl,
          content: isBinary ? '' : buf.toString('utf8'),
          startLine: info.startLine,
          endLine: info.endLine,
        });
      } catch (err) {
        const msg = (err.code === 'EACCES' || err.code === 'EPERM')
          ? 'macOS 系统隐私权限限制（TCC），当前后台服务无法直接读取该目录文件；你可以点击上方「复制路径」在电脑端查看。'
          : `无法读取文件：${err.message}`;
        return sendCompressedJson(req, res, 403, { error: msg, filePath: info.filePath });
      }
    }

    if (pathname === '/_files/raw' && (req.method === 'GET' || req.method === 'HEAD')) {
      const uri = url.searchParams.get('uri') || '';
      const forceDownload = url.searchParams.get('download') === '1';
      const info = resolveSafeLocalFile(uri);
      if (info.error) return sendCompressedJson(req, res, info.code || 400, info);
      if (info.size > 250 * 1024 * 1024) {
        return sendCompressedJson(req, res, 413, { error: '文件超过 250MB，请在电脑端直接打开' });
      }
      const ext = path.extname(info.filePath).toLowerCase();
      const name = path.basename(info.filePath);
      const inlineMime = IMAGE_MIME[ext] || VIDEO_MIME[ext] || AUDIO_MIME[ext] || PDF_MIME[ext] || '';
      const allowInline = Boolean(inlineMime) && !forceDownload;
      const contentType = allowInline
        ? inlineMime
        : (EXTRA_MIME[ext] && !/html|javascript|xml|svg/i.test(EXTRA_MIME[ext]) ? EXTRA_MIME[ext] : 'application/octet-stream');

      const baseHeaders = {
        'Content-Type': contentType,
        'Accept-Ranges': 'bytes',
        'Cache-Control': 'private, max-age=120',
        'X-Content-Type-Options': 'nosniff',
        'Content-Disposition': makeContentDisposition(name, allowInline),
      };
      if (ext === '.svg' && allowInline) {
        baseHeaders['Content-Security-Policy'] = "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'";
      }

      const rangeHeader = String(req.headers.range || '').trim();
      if (rangeHeader && info.size > 0) {
        const rm = rangeHeader.match(/^bytes=(\d*)-(\d*)$/);
        if (rm) {
          let start = rm[1] ? Number(rm[1]) : 0;
          let end = rm[2] ? Number(rm[2]) : info.size - 1;
          if (!rm[1] && rm[2]) {
            const suffix = Number(rm[2]);
            start = Math.max(0, info.size - suffix);
            end = info.size - 1;
          }
          if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || start >= info.size || start > end) {
            res.writeHead(416, { 'Content-Range': `bytes */${info.size}` });
            return res.end();
          }
          end = Math.min(end, info.size - 1);
          const chunkLen = end - start + 1;
          if (req.method === 'HEAD') {
            res.writeHead(206, { ...baseHeaders, 'Content-Range': `bytes ${start}-${end}/${info.size}`, 'Content-Length': chunkLen });
            return res.end();
          }
          const stream = fs.createReadStream(info.filePath, { start, end });
          stream.on('open', () => {
            res.writeHead(206, { ...baseHeaders, 'Content-Range': `bytes ${start}-${end}/${info.size}`, 'Content-Length': chunkLen });
            stream.pipe(res);
          });
          stream.on('error', (err) => {
            if (!res.headersSent) sendCompressedJson(req, res, 403, { error: `无法读取文件：${err.message}` });
            else res.end();
          });
          return;
        }
      }

      if (req.method === 'HEAD') {
        res.writeHead(200, { ...baseHeaders, 'Content-Length': info.size });
        return res.end();
      }
      const stream = fs.createReadStream(info.filePath);
      stream.on('open', () => {
        res.writeHead(200, { ...baseHeaders, 'Content-Length': info.size });
        stream.pipe(res);
      });
      stream.on('error', (err) => {
        if (!res.headersSent) {
          sendCompressedJson(req, res, 403, { error: `无法读取文件：${err.message}` });
        } else {
          res.end();
        }
      });
      return;
    }

    // Authenticated background Web Push endpoints (RFC 8291 aes128gcm + RFC 8292 VAPID + Urgency: high)
    if (pathname === '/_push/key' && req.method === 'GET') {
      const checkEp = url.searchParams.get('endpoint') || '';
      const deviceId = checkEp ? hashEndpoint(checkEp) : '';
      const hasDevice = Boolean(deviceId && pushState.subs.some((s) => s.id === deviceId));
      return sendCompressedJson(req, res, 200, {
        publicKey: pushState.vapid.publicKey,
        subsCount: pushState.subs.length,
        hasDevice,
        prefs: { notifySubagents: Boolean(pushState.prefs?.notifySubagents) },
        lastEvent: pushState.lastEvent || null,
        devices: pushState.subs.map((s) => ({
          id: s.id,
          host: s.host,
          ua: s.ua || '',
          createdAt: s.createdAt,
          lastStatus: s.lastStatus ?? null,
          lastOkAt: s.lastOkAt || null,
          lastError: s.lastError || '',
        })),
      });
    }
    if (pathname === '/_push/prefs' && req.method === 'POST') {
      try {
        const raw = await readBody(req, 4096);
        const body = JSON.parse(raw || '{}');
        pushState.prefs = { ...(pushState.prefs || {}), notifySubagents: Boolean(body.notifySubagents) };
        savePushState();
        return sendCompressedJson(req, res, 200, { ok: true, prefs: pushState.prefs });
      } catch (err) {
        return sendCompressedJson(req, res, 400, { error: err.message || '保存推送偏好失败' });
      }
    }
    if (pathname === '/_push/subscribe' && req.method === 'POST') {
      try {
        const raw = await readBody(req, 16384);
        const { subscription, ua } = JSON.parse(raw || '{}');
        const sub = upsertPushSubscription(subscription, ua || req.headers['user-agent'] || '');
        ensurePushWatcher();
        return sendCompressedJson(req, res, 200, {
          ok: true,
          id: sub.id,
          host: sub.host,
          subsCount: pushState.subs.length,
        });
      } catch (err) {
        return sendCompressedJson(req, res, 400, { error: err.message || '订阅参数无效' });
      }
    }
    if (pathname === '/_push/unsubscribe' && req.method === 'POST') {
      try {
        const raw = await readBody(req, 8192);
        const { endpoint } = JSON.parse(raw || '{}');
        const removed = removePushSubscription(endpoint);
        return sendCompressedJson(req, res, 200, { ok: true, removed, subsCount: pushState.subs.length });
      } catch (err) {
        return sendCompressedJson(req, res, 400, { error: err.message || '取消订阅失败' });
      }
    }
    if (pathname === '/_push/test' && req.method === 'POST') {
      try {
        const raw = await readBody(req, 8192);
        const { delayMs = 0, endpoint = '' } = JSON.parse(raw || '{}');
        const clampedDelay = Math.min(Math.max(Number(delayMs) || 0, 0), 15000);
        const targets = endpoint
          ? pushState.subs.filter((s) => s.endpoint === endpoint)
          : pushState.subs.slice();
        if (!targets.length) {
          return sendCompressedJson(req, res, 200, { ok: false, total: 0, delivered: 0, failed: 0, error: '当前没有已订阅设备，请先开启通知开关' });
        }
        const payload = {
          title: clampedDelay > 0 ? 'Antigravity 后台推送测试' : 'Antigravity 推送测试',
          body: clampedDelay > 0
            ? '如果你在锁屏或后台看到这条通知，说明远程后台推送已完全生效！'
            : '推送通道正常（Apple/FCM 已实时送达）',
          url: '/',
          tag: `ag-test-${Date.now().toString(36)}`,
        };
        if (clampedDelay > 0) {
          setTimeout(() => {
            sendPushToTargets(targets, payload).catch((err) => {
              console.error('[push] delayed test error:', err.message);
            });
          }, clampedDelay);
          return sendCompressedJson(req, res, 200, {
            ok: true,
            scheduled: true,
            delayMs: clampedDelay,
            total: targets.length,
          });
        }
        const report = await sendPushToTargets(targets, payload);
        return sendCompressedJson(req, res, 200, report);
      } catch (err) {
        return sendCompressedJson(req, res, 400, { error: err.message || '测试推送失败' });
      }
    }

    // Authenticated live activity endpoints (subagents & running background tasks from documented transcript.jsonl)
    if (pathname === '/_activity/active' && req.method === 'GET') {
      const idsParam = url.searchParams.get('ids') || '';
      const ids = idsParam ? idsParam.split(',').map((x) => x.trim()).filter(Boolean) : [];
      return sendCompressedJson(req, res, 200, getActiveOverview(ids));
    }
    if (pathname.startsWith('/_activity/conversation/') && req.method === 'GET') {
      const convId = pathname.slice('/_activity/conversation/'.length);
      if (!UUID_RE.test(convId)) return sendCompressedJson(req, res, 400, { error: '无效的会话 ID' });
      return sendCompressedJson(req, res, 200, parseConversationActivity(convId, 2 * 1024 * 1024, true));
    }
    if (pathname.startsWith('/_activity/subagent/') && req.method === 'GET') {
      const subId = pathname.slice('/_activity/subagent/'.length);
      if (!UUID_RE.test(subId)) return sendCompressedJson(req, res, 400, { error: '无效的子 Agent ID' });
      const tail = Number(url.searchParams.get('tail') || 45);
      const detail = readSubagentDetail(subId, Number.isFinite(tail) ? tail : 45);
      return sendCompressedJson(req, res, detail.error ? (detail.code || 400) : 200, detail);
    }

    // Authenticated workspace endpoints (Artifacts, File Tree, File Search, Git Diff, Folder Browser/Mkdir, Customization Catalog)
    if (pathname === '/_workspace/dirs' && req.method === 'GET') {
      const data = listBrowseDirs(url.searchParams.get('base') || '');
      return sendCompressedJson(req, res, data.error ? (data.code || 400) : 200, data);
    }
    if (pathname === '/_workspace/mkdir' && req.method === 'POST') {
      try {
        const raw = await readBody(req, 4096);
        const body = JSON.parse(raw || '{}');
        const data = createSafeDir(body.parentDir || '', body.name || '');
        return sendCompressedJson(req, res, data.error ? (data.code || 400) : 200, data);
      } catch (err) {
        return sendCompressedJson(req, res, 400, { error: err.message || '请求格式错误' });
      }
    }
    if (pathname.startsWith('/_workspace/artifacts/') && req.method === 'GET') {
      const convId = pathname.slice('/_workspace/artifacts/'.length);
      const data = listConversationArtifacts(convId);
      return sendCompressedJson(req, res, data.error ? (data.code || 400) : 200, data);
    }
    if (pathname === '/_workspace/tree' && req.method === 'GET') {
      const rDir = resolveSafeDir(url.searchParams.get('dir') || '', url.searchParams.get('project') || '');
      if (rDir.error) return sendCompressedJson(req, res, rDir.code || 404, rDir);
      const data = listWorkspaceTree(rDir.dir, url.searchParams.get('rel') || '');
      return sendCompressedJson(req, res, data.error ? (data.code || 400) : 200, data);
    }
    if (pathname === '/_workspace/search' && req.method === 'GET') {
      const rDir = resolveSafeDir(url.searchParams.get('dir') || '', url.searchParams.get('project') || '');
      if (rDir.error) return sendCompressedJson(req, res, rDir.code || 404, rDir);
      const data = searchWorkspaceFiles(rDir.dir, url.searchParams.get('q') || '', 35);
      return sendCompressedJson(req, res, 200, data);
    }
    if (pathname === '/_workspace/diff' && req.method === 'GET') {
      const rDir = resolveSafeDir(url.searchParams.get('dir') || '', url.searchParams.get('project') || '');
      if (rDir.error) return sendCompressedJson(req, res, rDir.code || 404, rDir);
      const relFile = url.searchParams.get('file') || '';
      if (relFile) {
        const data = getWorkspaceFileDiff(rDir.dir, relFile);
        return sendCompressedJson(req, res, data.error ? (data.code || 400) : 200, data);
      }
      return sendCompressedJson(req, res, 200, getWorkspaceGitStatus(rDir.dir));
    }
    if (pathname === '/_catalog/meta' && req.method === 'GET') {
      return sendCompressedJson(req, res, 200, getLocalCatalog());
    }

    return proxyRequest(req, res, pathname);
  }

  if (
    pathname.startsWith('/api/') ||
    pathname.startsWith('/_files/') ||
    pathname.startsWith('/_activity/') ||
    pathname.startsWith('/_push/') ||
    pathname.startsWith('/_workspace/') ||
    pathname.startsWith('/_catalog/')
  ) {
    res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    return res.end(JSON.stringify({ error: '未登录，请先输入访问口令' }));
  }

  const enc = pickEncoding(req);
  const body = enc ? compressBuffer(LOGIN_BUF, enc) : LOGIN_BUF;
  const h = {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': body.length,
  };
  if (enc) { h['Content-Encoding'] = enc; h.Vary = 'Accept-Encoding'; }
  res.writeHead(200, h);
  return res.end(body);
});

// Keep idle HTTP connections alive longer than Tailscale Funnel / reverse proxy reuse windows
// (prevents Node's default 5s keepAliveTimeout race that causes sporadic 502s on mobile polls!)
server.keepAliveTimeout = 65000;
server.headersTimeout = 66000;

server.listen(LISTEN_PORT, LISTEN_HOST, () => {
  console.log(`auth-proxy (br/gzip + cache + web-push) listening on http://${LISTEN_HOST}:${LISTEN_PORT} -> http://${UPSTREAM_HOST}:${UPSTREAM_PORT}`);
  if (pushState.subs.length) ensurePushWatcher();
});
