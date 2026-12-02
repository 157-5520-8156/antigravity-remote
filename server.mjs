import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const DAEMON_DIR = path.join(os.homedir(), '.gemini/antigravity/daemon');
const STATE_FILE = path.join(ROOT, 'state.json');
const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || '127.0.0.1';
const SERVICE = 'exa.language_server_pb.LanguageServerService';

let state = { vapid: null, pushSubs: [], convModels: {}, keepAwake: false };
try { Object.assign(state, JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'))); } catch {}
function saveState() {
  try { fs.writeFileSync(STATE_FILE, JSON.stringify(state)); } catch {}
}

function discover() {
  const files = fs.readdirSync(DAEMON_DIR)
    .filter(f => /^hub_\d+\.json$/.test(f))
    .map(f => ({ f, t: fs.statSync(path.join(DAEMON_DIR, f)).mtimeMs }))
    .sort((a, b) => b.t - a.t);
  for (const { f } of files) {
    try {
      const d = JSON.parse(fs.readFileSync(path.join(DAEMON_DIR, f), 'utf8'));
      process.kill(d.pid, 0);
      return { address: `127.0.0.1:${d.httpPort}`, csrf: d.csrfToken };
    } catch {}
  }
  throw new Error('no live Antigravity language_server found');
}

let target = discover();
setInterval(() => { try { target = discover(); } catch {} }, 15000).unref();

async function rpc(method, body) {
  const res = await fetch(`http://${target.address}/${SERVICE}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-codeium-csrf-token': target.csrf },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`${method} -> HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
  return res.json();
}

async function summaries() {
  return (await rpc('GetAllCascadeTrajectories', {})).trajectorySummaries || {};
}
async function ensureLoaded(id) {
  let s = await summaries();
  if (!s[id]) {
    await rpc('LoadTrajectory', { cascadeId: id });
    s = await summaries();
  }
  return s;
}

// ---------- step / interaction views ----------

const TOOL_FIELDS = ['proposedCommandLine', 'commandLine', 'cwd', 'absolutePathUri', 'pathUri', 'uri',
  'query', 'pattern', 'serverName', 'toolName', 'name', 'argumentsJson', 'url', 'description'];

function toolDetail(step) {
  const kind = (step.type || '').replace('CORTEX_STEP_TYPE_', '');
  const payloadKey = Object.keys(step).find(k =>
    !['type', 'status', 'metadata', 'error', 'requestedInteraction', 'completedInteractions',
      'permissions', 'taskDetails', 'customExtensions', 'userAnnotations', 'subtrajectory'].includes(k)
    && step[k] && typeof step[k] === 'object');
  const payload = payloadKey ? step[payloadKey] : {};
  const detail = {};
  for (const f of TOOL_FIELDS) {
    if (payload[f] != null && payload[f] !== '') detail[f] = String(payload[f]).slice(0, 2000);
  }
  let summary = detail.proposedCommandLine || detail.commandLine || detail.absolutePathUri ||
    detail.pathUri || detail.uri || detail.query || detail.pattern || detail.url ||
    (detail.serverName && detail.toolName ? `${detail.serverName}/${detail.toolName}` : '') ||
    detail.name || detail.description || '';
  try { summary = decodeURIComponent(summary); } catch {}
  return { kind, summary: summary.slice(0, 300), detail };
}

function interactionView(step, stepIndex, trajectoryId) {
  const ri = step.requestedInteraction || {};
  const kind = Object.keys(ri)[0] || 'approval';
  const spec = ri[kind] || {};
  const v = { stepIndex, trajectoryId, kind };
  if (kind === 'runCommand') {
    v.command = step.runCommand?.proposedCommandLine || step.runCommand?.commandLine || '';
    v.cwd = step.runCommand?.cwd || '';
  } else if (kind === 'permission') {
    v.action = spec.resource?.action || '';
    v.target = spec.resource?.target || '';
    v.reason = spec.reason || '';
    v.description = spec.actionDescription || '';
  } else if (kind === 'filePermission') {
    v.path = spec.absolutePathUri || '';
    v.isDirectory = !!spec.isDirectory;
  } else if (kind === 'askQuestion') {
    v.questions = (spec.questions || []).map(q => ({
      question: q.question || '', options: q.options || [], isMultiSelect: !!q.isMultiSelect,
    }));
  } else if (kind === 'elicitation') {
    v.message = spec.message || '';
    v.serverName = spec.serverName || '';
  } else if (kind === 'mcp') {
    v.summary = toolDetail(step).summary;
  } else if (kind === 'deploy') {
    v.options = spec.deployTargetOptions || [];
  }
  return v;
}

function waitingView(s) {
  return (s?.waitingSteps || []).map(w =>
    interactionView(w.step || {}, w.stepIndex, s.trajectoryId));
}

function stepView(step, idx) {
  const base = { idx, type: step.type, status: step.status };
  const t = step.type;
  if (t === 'CORTEX_STEP_TYPE_USER_INPUT') {
    const ui = step.userInput || {};
    base.role = 'user';
    base.text = ui.userResponse || (ui.items || []).map(i => i.text || '').join('\n');
    base.queued = !!ui.isQueuedMessage;
    base.attachments = [
      ...(ui.images || []).map(im => ({ name: im.caption || '图片', mimeType: im.mimeType || 'image/*' })),
      ...(ui.media || []).map(m => ({ name: m.displayName || '文件', mimeType: m.mimeType || '' })),
    ];
  } else if (t === 'CORTEX_STEP_TYPE_PLANNER_RESPONSE') {
    base.role = 'agent';
    base.text = (step.plannerResponse || {}).response || '';
    base.model = step.metadata?.requestedModel?.model || step.metadata?.requestedModel?.alias || '';
  } else if (t === 'CORTEX_STEP_TYPE_SYSTEM_MESSAGE') {
    base.role = 'system';
    const sm = step.systemMessage || {};
    base.text = (sm.renderInfo?.contentBlocks || []).map(b => b.markdown || '').join('\n') || sm.message || '';
  } else if (t === 'CORTEX_STEP_TYPE_ERROR_MESSAGE') {
    base.role = 'system';
    const em = step.errorMessage || {};
    base.text = em.error?.userErrorMessage || em.error?.shortError || em.message || '错误';
  } else {
    base.role = 'tool';
    Object.assign(base, toolDetail(step));
    base.text = base.summary || base.kind;
  }
  if (step.requestedInteraction && Object.keys(step.requestedInteraction).length) {
    base.waiting = interactionView(step, idx, '');
  }
  return base;
}

// ---------- metadata / projects ----------

const metaCache = new Map();
async function convMeta(id) {
  if (!metaCache.has(id)) {
    try {
      const d = await rpc('GetConversationMetadata', { conversationId: id });
      metaCache.set(id, { projectId: d.metadata?.projectId || '', numSteps: d.numSteps || 0 });
    } catch {
      metaCache.set(id, { projectId: '', numSteps: 0 });
    }
  }
  return metaCache.get(id);
}

async function projectList() {
  const { projectIds } = await rpc('ListProjects', {});
  const d = await rpc('ReadProjects', { ids: projectIds });
  return (d.projects || []).map(p => ({
    id: p.id,
    name: p.name || p.id.slice(0, 8),
    uri: p.projectResources?.resources?.[0]?.folderUri || '',
  }));
}

let defaultModelCache = null;
async function defaultModel() {
  if (defaultModelCache) return defaultModelCache;
  const d = await rpc('GetCascadeModelConfigData', {});
  const list = (d.clientModelConfigs || []).filter(m => !m.disabled && m.modelOrAlias?.model);
  const pick = list.find(m => m.isRecommended) || list[0];
  defaultModelCache = pick?.modelOrAlias?.model || '';
  return defaultModelCache;
}

// ---------- web push (RFC 8291 / 8188, zero deps) ----------

const b64u = b => Buffer.from(b).toString('base64url');

function ensureVapid() {
  if (state.vapid) return state.vapid;
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const raw = publicKey.export({ type: 'spki', format: 'der' }).subarray(-65);
  state.vapid = { publicKey: b64u(raw), privateJwk: privateKey.export({ format: 'jwk' }) };
  saveState();
  return state.vapid;
}

function derToRaw(der) {
  let p = 2;
  if (der[1] & 0x80) p = 2 + (der[1] & 0x7f);
  const rl = der[p + 1]; let r = der.subarray(p + 2, p + 2 + rl); p = p + 2 + rl;
  const sl = der[p + 1]; let s = der.subarray(p + 2, p + 2 + sl);
  r = r.subarray(Math.max(0, r.length - 32));
  s = s.subarray(Math.max(0, s.length - 32));
  const out = Buffer.alloc(64);
  r.copy(out, 32 - r.length);
  s.copy(out, 64 - s.length);
  return out;
}

function vapidJwt(aud) {
  const v = ensureVapid();
  const key = crypto.createPrivateKey({ key: v.privateJwk, format: 'jwk' });
  const data = b64u(JSON.stringify({ typ: 'JWT', alg: 'ES256' })) + '.' +
    b64u(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: 'mailto:antigravity-remote@localhost' }));
  const sig = derToRaw(crypto.sign('sha256', Buffer.from(data), key));
  return `${data}.${b64u(sig)}`;
}

function hkdfExpand(prk, info, len) {
  return crypto.createHmac('sha256', prk).update(Buffer.concat([info, Buffer.from([1])])).digest().subarray(0, len);
}

function encryptPush(sub, payload) {
  const uaPublic = Buffer.from(sub.keys.p256dh, 'base64url');
  const auth = Buffer.from(sub.keys.auth, 'base64url');
  const as = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const asPublic = as.publicKey.export({ type: 'spki', format: 'der' }).subarray(-65);
  const uaKey = crypto.createPublicKey({
    key: Buffer.concat([Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex'), uaPublic]),
    format: 'der', type: 'spki',
  });
  const ecdh = crypto.diffieHellman({ privateKey: as.privateKey, publicKey: uaKey });
  const ikm = Buffer.from(crypto.hkdfSync('sha256', ecdh, auth,
    Buffer.concat([Buffer.from('WebPush: info\0'), uaPublic, asPublic]), 32));
  const salt = crypto.randomBytes(16);
  const prk = crypto.createHmac('sha256', salt).update(ikm).digest();
  const cek = hkdfExpand(prk, Buffer.from('Content-Encoding: aes128gcm\0'), 16);
  const nonce = hkdfExpand(prk, Buffer.from('Content-Encoding: nonce\0'), 12);
  const cipher = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const ct = Buffer.concat([
    cipher.update(Buffer.concat([Buffer.from(payload), Buffer.from([2])])),
    cipher.final(), cipher.getAuthTag(),
  ]);
  const rs = Buffer.alloc(4); rs.writeUInt32BE(4096);
  return Buffer.concat([salt, rs, Buffer.from([65]), asPublic, ct]);
}

async function sendPush(sub, payload) {
  const body = encryptPush(sub, JSON.stringify(payload));
  const jwt = vapidJwt(new URL(sub.endpoint).origin);
  const res = await fetch(sub.endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Encoding': 'aes128gcm',
      'TTL': '86400',
      'Authorization': `vapid t=${jwt}, k=${ensureVapid().publicKey}`,
    },
    body,
  });
  if (res.status === 404 || res.status === 410) {
    state.pushSubs = state.pushSubs.filter(s => s.endpoint !== sub.endpoint);
    saveState();
    return false;
  }
  if (!res.ok) throw new Error(`push ${res.status}: ${(await res.text()).slice(0, 150)}`);
  return true;
}

function notifyAll(payload) {
  for (const sub of [...state.pushSubs]) {
    sendPush(sub, payload).catch(e => console.error('push failed:', e.message));
  }
}

// ---------- background watcher: completion / approval notifications ----------

const prevWatch = new Map();
setInterval(async () => {
  try {
    const sums = await summaries();
    for (const [id, s] of Object.entries(sums)) {
      const p = prevWatch.get(id) || { status: s.status, waiting: (s.waitingSteps || []).length };
      const waiting = (s.waitingSteps || []).length;
      const title = s.annotations?.title || s.summary || id.slice(0, 8);
      if (state.pushSubs.length) {
        if (p.status === 'CASCADE_RUN_STATUS_RUNNING' && s.status === 'CASCADE_RUN_STATUS_IDLE') {
          notifyAll({ title: '任务完成', body: title, tag: id, url: '/#' + id });
        }
        if (waiting > p.waiting) {
          notifyAll({ title: '需要你的确认', body: title, tag: id + '-w', url: '/#' + id });
        }
      }
      prevWatch.set(id, { status: s.status, waiting });
    }
  } catch {}
}, 3000).unref();

// ---------- keep awake ----------

let caff = null;
function setKeepAwake(on) {
  if (on && !caff) {
    caff = spawn('caffeinate', ['-i'], { stdio: 'ignore' });
    caff.on('exit', () => { caff = null; });
  } else if (!on && caff) {
    caff.kill(); caff = null;
  }
  state.keepAwake = !!on;
  saveState();
}
if (state.keepAwake) setKeepAwake(true);
process.on('exit', () => { if (caff) caff.kill(); });

// ---------- http ----------

const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.webmanifest': 'application/manifest+json', '.png': 'image/png', '.svg': 'image/svg+xml',
  '.json': 'application/json',
};

async function readBody(req) {
  let body = '';
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 60 * 1024 * 1024) throw new Error('body too large');
  }
  return JSON.parse(body || '{}');
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const send = (code, obj) => {
    res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(obj));
  };
  try {
    if (req.method === 'GET' && url.pathname === '/api/conversations') {
      const [search, projects, sums] = await Promise.all([
        rpc('SearchConversations', { query: '', limit: 500 }),
        projectList(),
        summaries(),
      ]);
      const pmap = Object.fromEntries(projects.map(p => [p.id, p.name]));
      const results = search.results || [];
      const metas = await Promise.all(results.map(r => convMeta(r.cascadeId)));
      const list = results.map((r, i) => {
        const s = sums[r.cascadeId];
        const m = metas[i];
        let ws = r.workspaceName || '';
        try { ws = decodeURIComponent(ws); } catch {}
        const ann = s?.annotations || {};
        return {
          id: r.cascadeId,
          title: ann.title || r.title || s?.summary || r.cascadeId.slice(0, 8),
          status: s?.status || 'CASCADE_RUN_STATUS_UNLOADED',
          stepCount: s?.stepCount ?? m.numSteps,
          lastModifiedTime: r.lastModifiedTime || s?.lastModifiedTime || '',
          projectId: m.projectId,
          projectName: pmap[m.projectId] || ws || '未分组',
          workspace: ws,
          waiting: (s?.waitingSteps || []).length,
          pinned: !!ann.pinned,
          archived: !!ann.archived,
        };
      }).sort((a, b) => (b.lastModifiedTime || '').localeCompare(a.lastModifiedTime || ''));
      return send(200, { conversations: list });
    }

    if (req.method === 'GET' && url.pathname === '/api/projects') {
      return send(200, { projects: await projectList() });
    }

    if (req.method === 'GET' && url.pathname === '/api/models') {
      const d = await rpc('GetCascadeModelConfigData', {});
      const models = (d.clientModelConfigs || []).map(m => ({
        id: m.modelOrAlias?.model || m.modelOrAlias?.alias || '',
        label: m.label || m.modelId || '',
        disabled: !!m.disabled,
        supportsImages: !!m.supportsImages,
      })).filter(m => m.id);
      return send(200, { models });
    }

    if (req.method === 'POST' && url.pathname === '/api/conversations/new') {
      const { projectId, text, model } = await readBody(req);
      const projects = await projectList();
      const p = projects.find(x => x.id === projectId);
      if (!p) return send(400, { error: 'unknown projectId' });
      const useModel = model || await defaultModel();
      const body = {
        source: 'CORTEX_TRAJECTORY_SOURCE_CASCADE_CLIENT',
        trajectoryType: 'CORTEX_TRAJECTORY_TYPE_CASCADE',
        workspaceUris: p.uri ? [p.uri] : [],
        projectEnvConfig: { projectId: p.id },
      };
      if (useModel) body.requestedModel = useModel;
      const d = await rpc('StartCascade', body);
      const id = d.cascadeId;
      if (!id) return send(502, { error: 'StartCascade returned no cascadeId' });
      if (useModel) { state.convModels[id] = useModel; saveState(); }
      if (text && text.trim()) {
        const msg = { cascadeId: id, items: [{ text }], clientMessageId: crypto.randomUUID() };
        if (useModel) msg.cascadeConfig = { plannerConfig: { requestedModel: { model: useModel } } };
        await rpc('SendUserCascadeMessage', msg);
      }
      return send(200, { id });
    }

    const m = url.pathname.match(/^\/api\/conversations\/([0-9a-f-]+)(\/message|\/cancel|\/interaction|\/annotations)?$/);
    if (m) {
      const id = m[1];
      if (req.method === 'GET' && !m[2]) {
        const sums = await ensureLoaded(id);
        const meta = sums[id];
        const cm = await convMeta(id);
        const total = meta?.stepCount ?? cm.numSteps;
        const offset = Math.max(0, total - Number(url.searchParams.get('window') || 80));
        const d = await rpc('GetCascadeTrajectorySteps', {
          cascadeId: id,
          stepOffset: offset,
          verbosity: 'CLIENT_TRAJECTORY_VERBOSITY_PROD_UI',
        });
        return send(200, {
          id,
          title: meta?.annotations?.title || meta?.summary || '',
          status: meta?.status || 'CASCADE_RUN_STATUS_IDLE',
          totalSteps: total,
          offset,
          trajectoryId: meta?.trajectoryId || '',
          model: state.convModels[id] || '',
          pinned: !!meta?.annotations?.pinned,
          archived: !!meta?.annotations?.archived,
          waiting: waitingView(meta),
          steps: (d.steps || []).map((s, i) => stepView(s, offset + i)),
        });
      }
      if (req.method === 'POST' && m[2] === '/message') {
        const { text, images, files, model, strategy } = await readBody(req);
        if ((!text || !text.trim()) && !images?.length && !files?.length) {
          return send(400, { error: 'text or attachment required' });
        }
        await ensureLoaded(id);
        const msg = { cascadeId: id, items: [{ text: text || '' }], clientMessageId: crypto.randomUUID() };
        const media = [
          ...(images || []).map(im => ({ mimeType: im.mimeType, inlineData: im.data, displayName: im.name || 'image' })),
          ...(files || []).map(f => ({ mimeType: f.mimeType, inlineData: f.data, displayName: f.name || 'file' })),
        ];
        if (media.length) msg.media = media;
        const useModel = model || state.convModels[id];
        if (model) { state.convModels[id] = model; saveState(); }
        if (useModel) msg.cascadeConfig = { plannerConfig: { requestedModel: useModel.startsWith('MODEL_ALIAS_') ? { alias: useModel } : { model: useModel } } };
        if (strategy === 'queue') msg.deliveryStrategy = 'MESSAGE_DELIVERY_STRATEGY_WHEN_IDLE';
        else if (strategy === 'steer') msg.deliveryStrategy = 'MESSAGE_DELIVERY_STRATEGY_NEXT_INVOCATION';
        await rpc('SendUserCascadeMessage', msg);
        return send(200, { ok: true });
      }
      if (req.method === 'POST' && m[2] === '/cancel') {
        await rpc('CancelCascadeInvocation', { cascadeId: id });
        return send(200, { ok: true });
      }
      if (req.method === 'POST' && m[2] === '/interaction') {
        const { stepIndex, allow, scope, instruction, responses, cancelled, command, action } = await readBody(req);
        const sums = await ensureLoaded(id);
        const s = sums[id];
        const w = (s?.waitingSteps || []).find(x => x.stepIndex === stepIndex);
        if (!w) return send(409, { error: '该步骤不再等待确认' });
        const kind = Object.keys(w.step?.requestedInteraction || {})[0] || 'approvalInteraction';
        const inter = { trajectoryId: s.trajectoryId, stepIndex };
        if (kind === 'runCommand') {
          inter.runCommand = { confirm: !!allow };
          if (command) inter.runCommand.submittedCommandLine = command;
        } else if (kind === 'permission') {
          inter.permission = { allow: !!allow, scope: scope || 'PERMISSION_SCOPE_ONCE' };
          if (instruction) inter.permission.userDenyInstruction = instruction;
        } else if (kind === 'filePermission') {
          inter.filePermission = { allow: !!allow };
        } else if (kind === 'askQuestion') {
          inter.askQuestion = { responses: responses || [] };
          if (cancelled) inter.askQuestion.cancelled = true;
        } else if (kind === 'elicitation') {
          inter.elicitation = { action: action || (allow ? 'accept' : 'decline') };
        } else {
          inter[kind] = { confirm: !!allow };
        }
        await rpc('HandleCascadeUserInteraction', { cascadeId: id, interaction: inter });
        return send(200, { ok: true });
      }
      if (req.method === 'POST' && m[2] === '/annotations') {
        const body = await readBody(req);
        const ann = {};
        if (typeof body.title === 'string') ann.title = body.title;
        if (typeof body.pinned === 'boolean') ann.pinned = body.pinned;
        if (typeof body.archived === 'boolean') ann.archived = body.archived;
        await rpc('UpdateConversationAnnotations', { cascadeId: id, annotations: ann, mergeAnnotations: true });
        return send(200, { ok: true });
      }
    }

    if (url.pathname === '/api/push/key' && req.method === 'GET') {
      return send(200, { publicKey: ensureVapid().publicKey, subscribed: state.pushSubs.length > 0 });
    }
    if (url.pathname === '/api/push/subscribe' && req.method === 'POST') {
      const { subscription } = await readBody(req);
      if (!subscription?.endpoint || !subscription?.keys?.p256dh || !subscription?.keys?.auth) {
        return send(400, { error: 'invalid subscription' });
      }
      if (!state.pushSubs.some(s => s.endpoint === subscription.endpoint)) {
        state.pushSubs.push(subscription);
        saveState();
      }
      return send(200, { ok: true });
    }
    if (url.pathname === '/api/push/unsubscribe' && req.method === 'POST') {
      const { endpoint } = await readBody(req);
      state.pushSubs = state.pushSubs.filter(s => s.endpoint !== endpoint);
      saveState();
      return send(200, { ok: true });
    }
    if (url.pathname === '/api/push/test' && req.method === 'POST') {
      notifyAll({ title: 'Antigravity Remote', body: '通知测试成功', tag: 'test', url: '/' });
      return send(200, { ok: true, subs: state.pushSubs.length });
    }

    if (url.pathname === '/api/keepawake') {
      if (req.method === 'POST') {
        const { on } = await readBody(req);
        setKeepAwake(on);
      }
      return send(200, { on: state.keepAwake });
    }

    // static
    if (req.method === 'GET' || req.method === 'HEAD') {
      let p = url.pathname === '/' ? '/index.html' : url.pathname;
      const file = path.normalize(path.join(ROOT, 'public', p));
      if (file.startsWith(path.join(ROOT, 'public')) && fs.existsSync(file) && fs.statSync(file).isFile()) {
        res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' });
        return res.end(fs.readFileSync(file));
      }
    }
    send(404, { error: 'not found' });
  } catch (e) {
    send(502, { error: String(e.message || e) });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`antigravity-remote bridge on http://${HOST}:${PORT} -> ${target.address}`);
});