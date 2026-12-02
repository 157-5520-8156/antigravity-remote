#!/usr/bin/env node
// Pure HTTP authentication & performance-optimizing reverse proxy for antigravity-remote.
// Features:
// - HMAC-signed HttpOnly/Secure 30-day session cookie + brute-force rate limiting
// - Brotli / Gzip response compression (cuts HTML & JSON payloads by 5x-8x over mobile)
// - Immutable Cache-Control on /art/* & /icons/* + WebP MIME fix + ETag/304 on /
// - Persistent HTTP Keep-Alive connection pool to local upstream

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

function proxyRequest(req, res, pathname) {
  const headers = { ...req.headers, host: `${UPSTREAM_HOST}:${UPSTREAM_PORT}` };
  delete headers.cookie;
  delete headers['accept-encoding']; // let auth-proxy handle br/gzip cleanly

  const upReq = http.request(
    {
      hostname: UPSTREAM_HOST,
      port: UPSTREAM_PORT,
      path: req.url,
      method: req.method,
      headers,
      agent: upstreamAgent,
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
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: `本地服务 (${UPSTREAM_PORT}) 未启动或连接失败: ${err.message}` }));
    }
  });
  req.pipe(upReq);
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
  try { return JSON.parse(val); } catch { return val; }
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
    return { name, label: '定时', summary: dur ? `${dur}s` : String(cron || '') };
  }
  if (name === 'search_web') {
    return { name, label: '搜索', summary: String(g('query') || '').slice(0, 80) };
  }
  if (name === 'run_workflow') {
    return { name, label: '工作流', summary: String(g('Description') || '').slice(0, 80) };
  }
  return { name, label: name || '工具', summary: '' };
}

function extractBgTasksFromEntries(entries) {
  const tasks = new Map();
  let lastToolDesc = '';
  for (const s of entries) {
    if (s.type === 'PLANNER_RESPONSE' && Array.isArray(s.tool_calls)) {
      for (const tc of s.tool_calls) {
        if (tc.name === 'run_command' || tc.name === 'schedule' || tc.name === 'run_workflow') {
          const d = describeToolCall(tc);
          if (d.summary) lastToolDesc = d.summary;
        }
        if (tc.name === 'manage_task') {
          const action = String(unquoteArg((tc.args || {}).Action) || '');
          const tid = String(unquoteArg((tc.args || {}).TaskId) || '');
          if (action === 'kill' && tid && tasks.has(tid)) {
            tasks.get(tid).status = 'done';
          }
        }
      }
    } else if (s.type === 'GENERIC' && typeof s.content === 'string') {
      const m = s.content.match(/background task with task id:\s*([^\s\n]+)/i);
      if (m) {
        const taskId = m[1].trim();
        const dm = s.content.match(/Task Description:\s*([^\n]+)/i);
        const desc = (lastToolDesc || (dm ? dm[1].trim() : taskId)).slice(0, 100);
        tasks.set(taskId, {
          id: taskId,
          stepIndex: s.step_index,
          description: desc,
          createdAt: s.created_at || '',
          status: s.status === 'RUNNING' ? 'running' : 'done',
        });
      }
    } else if (s.type === 'SYSTEM_MESSAGE' && typeof s.content === 'string') {
      for (const [tid, rec] of tasks.entries()) {
        if (s.content.includes(`sender=${tid}`) || s.content.includes(`"${tid}"`)) {
          rec.status = 'done';
        }
      }
    }
  }
  return [...tasks.values()].filter((t) => t.status === 'running');
}

function summarizeSubagentState(subId, meta) {
  const tail = readTranscriptTail(subId, 96 * 1024);
  if (!tail || !tail.entries.length) {
    return {
      ...meta,
      status: meta.killed ? 'killed' : (meta.repliedAt ? 'done' : 'idle'),
      steps: 0,
      ageSec: null,
      updatedAt: meta.createdAt || '',
      lastAction: meta.lastReply || '',
      activeTask: null,
    };
  }
  const entries = tail.entries;
  const last = entries[entries.length - 1];
  const ageSec = Math.max(0, Math.round((Date.now() - tail.mtimeMs) / 1000));
  const steps = Number.isFinite(last.step_index) ? last.step_index + 1 : entries.length;
  const activeTasks = extractBgTasksFromEntries(entries);
  const activeTask = activeTasks[activeTasks.length - 1] || null;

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

  let status = 'idle';
  if (meta.killed) {
    status = 'killed';
  } else if (
    last.status === 'RUNNING' ||
    (activeTask && ageSec < 900) ||
    (lastIsToolCall && ageSec < 600) ||
    ((last.type === 'GENERIC' || last.type === 'USER_INPUT' || last.type === 'SYSTEM_MESSAGE') && ageSec < 240)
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
  if (!tail) return { convId, liveStep: null, activeTasks: [], subagents: [], runningSubagentCount: 0, runningTaskCount: 0, ...(includeMedia ? { stepMedia: {} } : {}) };
  const entries = tail.entries;
  const pendingInvokes = [];
  const subMap = new Map();
  const stepMedia = includeMedia ? {} : null;

  for (const s of entries) {
    if (includeMedia && Array.isArray(s.media) && s.media.length && Number.isFinite(s.step_index)) {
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
          const rec = String(unquoteArg(args.Recipient) || '');
          if (subMap.has(rec)) {
            const sub = subMap.get(rec);
            sub.repliedAt = null;
            sub.killed = false;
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
          killed: false,
          repliedAt: null,
          lastReply: '',
        });
      }
    } else if (s.type === 'SYSTEM_MESSAGE' && typeof s.content === 'string') {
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

  // Live step for the parent conversation itself
  let liveStep = null;
  if (entries.length) {
    const last = entries[entries.length - 1];
    const ageSec = Math.max(0, Math.round((Date.now() - tail.mtimeMs) / 1000));
    const lastHasTools = last.type === 'PLANNER_RESPONSE' && Array.isArray(last.tool_calls) && last.tool_calls.length > 0;
    if (last.status === 'RUNNING' || (lastHasTools && ageSec < 120) || ((last.type === 'GENERIC' || last.type === 'USER_INPUT') && ageSec < 30)) {
      let label = '执行中', summary = '';
      for (let i = entries.length - 1; i >= Math.max(0, entries.length - 4); i--) {
        if (entries[i].type === 'PLANNER_RESPONSE' && Array.isArray(entries[i].tool_calls) && entries[i].tool_calls.length) {
          const d = describeToolCall(entries[i].tool_calls[entries[i].tool_calls.length - 1]);
          label = d.label; summary = d.summary;
          break;
        }
      }
      liveStep = { active: true, label, summary, ageSec };
    }
  }

  const runningSubagentCount = subagents.filter((x) => x.status === 'running').length;
  return {
    convId,
    updatedAt: tail.updatedAt,
    liveStep,
    activeTasks,
    subagents: subagents.slice(0, 16),
    runningSubagentCount,
    runningTaskCount: activeTasks.length,
    ...(includeMedia ? { stepMedia } : {}),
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
    if (childSet.has(id)) continue; // skip subagents from top-level parent map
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
  return { byParent, runningSubagents, activeTasks };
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
      items.push({ idx: s.step_index, role: 'system', status: s.status, createdAt: s.created_at, text: String(s.content || '').slice(0, 600) });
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
  const topic = payloadObj.tag ? String(payloadObj.tag).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 32) : '';
  const headers = {
    Authorization: buildVapidAuthHeader(targetUrl),
    'Content-Encoding': 'aes128gcm',
    'Content-Type': 'application/octet-stream',
    'Content-Length': encrypted.length,
    TTL: String(ttl),
    Urgency: urgency,
    ...(topic ? { Topic: topic } : {}),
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

function getLastReplySnippet(convId) {
  const tail = readTranscriptTail(convId, 64 * 1024);
  if (!tail || !tail.entries.length) return { snippet: '', canceled: false };
  const entries = tail.entries;
  const last = entries[entries.length - 1];
  const canceled = /CANCEL/i.test(String(last?.status || ''));
  for (let i = entries.length - 1; i >= Math.max(0, entries.length - 6); i--) {
    const s = entries[i];
    if (s.type === 'PLANNER_RESPONSE' && s.content && String(s.content).trim()) {
      const clean = String(s.content)
        .replace(/```[\s\S]*?```/g, '[代码]')
        .replace(/!\[[^\]]*\]\([^)]+\)/g, '[图片]')
        .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
        .replace(/[#>*`_]+/g, '')
        .replace(/\s+/g, ' ')
        .trim();
      return { snippet: clean.slice(0, 72), canceled };
    }
  }
  return { snippet: '', canceled };
}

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

    if (!watcherReady) {
      for (const c of list) {
        prevConvState.set(c.id, { status: String(c.status || ''), waiting: Number(c.waiting || 0), title: String(c.title || 'Antigravity') });
      }
      for (const s of (overview.runningSubagents || [])) {
        prevSubState.set(s.id, { role: s.role, parentId: s.parentId, typeName: s.typeName });
      }
      watcherReady = true;
      return;
    }

    const toSend = [];
    for (const c of list) {
      const id = c.id;
      const curStatus = String(c.status || '');
      const curWaiting = Number(c.waiting || 0);
      const title = String(c.title || 'Antigravity 对话');
      const prev = prevConvState.get(id);

      if (prev) {
        // 1. Approval / AskQuestion needed
        if (curWaiting > prev.waiting) {
          if (canPushDedup(`wait:${id}:${curWaiting}`, 10000)) {
            toSend.push({
              title: '需要你的确认',
              body: `${title} · 有 ${curWaiting} 项待审批或提问`,
              url: `/#${id}`,
              tag: `wait-${id.slice(0, 8)}`,
            });
          }
        }
        // 2. Main task finished (RUNNING -> non-RUNNING, not waiting, not manually canceled)
        else if (/RUNNING/i.test(prev.status) && !/RUNNING/i.test(curStatus) && curWaiting === 0) {
          const { snippet, canceled } = getLastReplySnippet(id);
          if (!canceled && !/ERROR|FAIL/i.test(curStatus) && canPushDedup(`done:${id}`, 12000)) {
            toSend.push({
              title: '任务已完成',
              body: snippet ? `${title}：${snippet}` : `${title} 已完成回复`,
              url: `/#${id}`,
              tag: `done-${id.slice(0, 8)}`,
            });
          }
        }
        // 3. Error
        if (!/ERROR|FAIL/i.test(prev.status) && /ERROR|FAIL/i.test(curStatus)) {
          if (canPushDedup(`err:${id}`, 20000)) {
            toSend.push({
              title: '任务出现异常',
              body: title,
              url: `/#${id}`,
              tag: `err-${id.slice(0, 8)}`,
            });
          }
        }
      }
      prevConvState.set(id, { status: curStatus, waiting: curWaiting, title });
    }

    // 4. Subagent transitions (running -> done)
    const curRunSubs = new Map();
    for (const s of (overview.runningSubagents || [])) {
      curRunSubs.set(s.id, { role: s.role, parentId: s.parentId, typeName: s.typeName });
    }
    for (const [subId, meta] of prevSubState.entries()) {
      if (!curRunSubs.has(subId)) {
        const st = summarizeSubagentState(subId, { id: subId, ...meta, killed: false, repliedAt: null, createdAt: '' });
        if (st.status === 'done' && canPushDedup(`sub:${subId}`, 20000)) {
          toSend.push({
            title: '子代理已完成',
            body: `${meta.role || '子代理'}${st.lastAction ? '：' + st.lastAction.slice(0, 65) : ' 已完成任务'}`,
            url: meta.parentId ? `/#${meta.parentId}` : '/',
            tag: `sub-${subId.slice(0, 8)}`,
          });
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

    return proxyRequest(req, res, pathname);
  }

  if (pathname.startsWith('/api/') || pathname.startsWith('/_files/') || pathname.startsWith('/_activity/') || pathname.startsWith('/_push/')) {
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

server.listen(LISTEN_PORT, LISTEN_HOST, () => {
  console.log(`auth-proxy (br/gzip + cache + web-push) listening on http://${LISTEN_HOST}:${LISTEN_PORT} -> http://${UPSTREAM_HOST}:${UPSTREAM_PORT}`);
  if (pushState.subs.length) ensurePushWatcher();
});
