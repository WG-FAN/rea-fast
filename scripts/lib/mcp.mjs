// 常驻会话：服务本体（MCP 桥）+ 客户端 + 平台服务注册
// 关键事实：进程活着 = 分析结果活着。Ghidra 分析结果只存在会话内存里
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn, execFileSync } from 'node:child_process';
import readline from 'node:readline';
import { IS_WIN, IS_MAC, SCRIPTS, readCfg } from './config.mjs';

const SELF = path.join(SCRIPTS, 'rea.mjs');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------- HTTP 小工具 ----------------
function httpJson(port, pathname, method = 'GET', payload = null, timeoutMs = 1800000) {
  return new Promise((resolve, reject) => {
    const data = payload ? JSON.stringify(payload) : null;
    const req = http.request({
      host: '127.0.0.1', port, path: pathname, method,
      headers: data ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } : {},
    }, (res) => {
      let b = '';
      res.setEncoding('utf8');
      res.on('data', (c) => (b += c));
      res.on('end', () => { try { resolve(JSON.parse(b)); } catch { reject(new Error('返回不是 JSON: ' + b.slice(0, 200))); } });
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error('客户端超时')));
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

export async function health(port, timeoutMs = 2500) {
  try { return await httpJson(port, '/health', 'GET', null, timeoutMs); } catch { return null; }
}

// ---------------- 服务注册（按平台） ----------------
function logDir() {
  const d = IS_WIN
    ? path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'rea-fast')
    : path.join(os.homedir(), '.local', 'state', 'rea-fast');
  fs.mkdirSync(d, { recursive: true });
  return d;
}
export function logPath() { return path.join(logDir(), 'rea-serve.log'); }

function haveCmd(cmd, args = ['--version']) {
  try { execFileSync(cmd, args, { stdio: 'ignore', timeout: 8000 }); return true; } catch { return false; }
}

export function serviceKind() {
  if (IS_WIN) return 'schtasks';
  // 容器里 systemctl 命令可能装着，但 systemd 没跑：以 /run/systemd/system 为准
  if (process.platform === 'linux' && fs.existsSync('/run/systemd/system') && haveCmd('systemctl', ['--version'])) return 'systemd-user';
  return 'detached';
}

// 用探测到的最佳 node 起服务（PATH 里那个可能低于 REA 门槛）
function nodeFor(conf) {
  return conf && conf.nodeExe && fs.existsSync(conf.nodeExe) ? conf.nodeExe : process.execPath;
}

const unitName = (conf) => conf.serveTask.replace(/[^A-Za-z0-9_.-]/g, '') + '.service';
function unitPath(conf) { return path.join(os.homedir(), '.config', 'systemd', 'user', unitName(conf)); }

// 注册：Windows 走计划任务（提权 shell 直调会 provider_unavailable，必须非提权令牌）
export function registerService(conf) {
  const kind = serviceKind();
  if (kind === 'schtasks') {
    const tr = `"${nodeFor(conf)}" "${SELF}" serve`;
    const r = spawnSyncQuiet('schtasks', ['/create', '/tn', conf.serveTask, '/tr', tr, '/sc', 'once', '/st', '23:59', '/it', '/f']);
    if (r.code !== 0) {
      // 已有任务但属别的账号时 /create /f 也可能失败：沿用其原入口
      return { kind, ok: false, detail: (r.out || '').trim().slice(0, 300) };
    }
    return { kind, ok: true, detail: `计划任务 ${conf.serveTask} 已指向本技能入口` };
  }
  if (kind === 'systemd-user') {
    const p = unitPath(conf);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    const env = [
      `Environment=REA_SERVE_PORT=${conf.servePort}`,
      `Environment=REA_SERVE_LOG=${logPath()}`,
      conf.reaEntry ? `Environment=REA_ENTRY=${conf.reaEntry}` : '',
      conf.ghidraDir ? `Environment=GHIDRA_INSTALL_DIR=${conf.ghidraDir}` : '',
      conf.javaHome ? `Environment=JAVA_HOME=${conf.javaHome}` : '',
      'Environment=REA_GHIDRA_STARTUP_TIMEOUT_MS=1800000',
    ].filter(Boolean).join('\n');
    fs.writeFileSync(p, `[Unit]
Description=REA resident analysis session (rea-fast)

[Service]
Type=simple
${env}
ExecStart="${nodeFor(conf)}" "${SELF}" serve
Restart=no

[Install]
WantedBy=default.target
`, 'utf8');
    spawnSyncQuiet('systemctl', ['--user', 'daemon-reload']);
    return { kind, ok: true, detail: `systemd --user 单元已写入 ${p}` };
  }
  return { kind, ok: true, detail: '无 systemd：按需以独立进程拉起（pidfile 记录）' };
}

function spawnSyncQuiet(cmd, args) {
  try {
    const out = execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 30000 });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status || 1, out: String(e.stdout || '') + String(e.stderr || '') };
  }
}

function startService(conf) {
  const kind = serviceKind();
  if (kind === 'schtasks') return spawnSyncQuiet('schtasks', ['/run', '/tn', conf.serveTask]).code === 0;
  if (kind === 'systemd-user') {
    const r = spawnSyncQuiet('systemctl', ['--user', 'start', unitName(conf)]);
    if (r.code === 0) return true;
    return startDetached(conf);
  }
  return startDetached(conf);
}

function startDetached(conf) {
  try {
    const out = fs.openSync(logPath(), 'a');
    const p = spawn(nodeFor(conf), [SELF, 'serve'], { detached: true, stdio: ['ignore', out, out] });
    p.unref();
    fs.writeFileSync(path.join(logDir(), 'rea-serve.pid'), String(p.pid), 'utf8');
    return true;
  } catch { return false; }
}

// 确保服务在线：不在线就拉起，等就绪
export async function ensureServer(conf, { quiet = false } = {}) {
  const h = await health(conf.servePort);
  if (h && h.ok && h.tools > 0) return h;
  if (!quiet) process.stderr.write(`[*] 常驻会话未就绪，正在拉起（${serviceKind()}）...\n`);
  if (!startService(conf)) {
    if (!quiet) process.stderr.write('[!] 拉起失败：先跑 node rea.mjs install\n');
    return null;
  }
  for (let i = 0; i < 120; i++) {
    await sleep(1000);
    const h2 = await health(conf.servePort);
    if (h2 && h2.ok && h2.tools > 0) {
      if (!quiet) process.stderr.write(`[*] 会话就绪，工具 ${h2.tools} 个\n`);
      return h2;
    }
  }
  if (!quiet) process.stderr.write('[!] 120 秒未就绪，看日志: ' + logPath() + '\n');
  return null;
}

// 一条工具调用
export async function callTool(conf, name, args = {}, timeoutMs = 1800000) {
  const ok = await ensureServer(conf);
  if (!ok) throw new Error('常驻会话不可用（能力降级，不是失败）');
  const r = await httpJson(conf.servePort, '/call', 'POST', { name, arguments: args, timeoutMs: timeoutMs + 60000 }, timeoutMs + 120000);
  if (r.error) throw new Error(typeof r.error === 'string' ? r.error : JSON.stringify(r.error).slice(0, 500));
  const content = r.result?.content;
  if (Array.isArray(content)) return { json: parseContent(content), text: content.map((c) => c.text ?? JSON.stringify(c)).join('\n'), ms: r.ms };
  return { json: r.result, text: typeof r.result === 'string' ? r.result : JSON.stringify(r.result, null, 2), ms: r.ms };
}

function parseContent(content) {
  for (const c of content) {
    if (typeof c.text === 'string') {
      try { return JSON.parse(c.text); } catch { /* 不是 JSON */ }
    }
  }
  return null;
}

export async function listTools(conf, q = '') {
  await ensureServer(conf);
  return httpJson(conf.servePort, '/tools?q=' + encodeURIComponent(q), 'GET', null, 60000);
}

export async function toolSchema(conf, name) {
  await ensureServer(conf);
  return httpJson(conf.servePort, '/schema?name=' + encodeURIComponent(name), 'GET', null, 60000);
}

// ---------------- 服务本体 ----------------
export async function runServe() {
  const cfg = readCfg();
  let entry = process.env.REA_ENTRY || cfg.reaEntry;
  let ghidra = process.env.GHIDRA_INSTALL_DIR || cfg.ghidraDir;
  let java = process.env.JAVA_HOME || cfg.javaHome;
  if (!entry || !fs.existsSync(entry)) {
    // 计划任务起来时 config.json 可能还没写回：现探测一次，别直接失败
    try {
      const { detect } = await import('./config.mjs');
      const d = await detect({ deep: true });
      entry = entry || d.reaEntry;
      ghidra = ghidra || d.ghidraDir;
      java = java || d.javaHome;
      if (d.nodeExe && fs.existsSync(d.nodeExe)) cfg.nodeExe = d.nodeExe;
    } catch { /* 探测失败就走下面的报错 */ }
  }
  const port = Number(process.env.REA_SERVE_PORT || cfg.servePort || 9471);
  const idleMs = Number(process.env.REA_SERVE_IDLE_MS || 15 * 60 * 1000);
  const log = process.env.REA_SERVE_LOG || logPath();

  const say = (m) => {
    const line = `[${new Date().toISOString()}] ${m}`;
    try { process.stdout.write(line + '\n'); } catch { }
    try { fs.appendFileSync(log, line + '\n'); } catch { }
  };

  if (!entry || !fs.existsSync(entry)) {
    say('[!] 找不到 rea-agents（' + (entry || '未探测') + '）：npm i -g rea-agents 后重跑 node rea.mjs install');
    return 1;
  }

  // macOS / Linux 才吃 checkpoint（Windows 上无效，官方限定）
  const ckpt = !IS_WIN ? (process.env.REA_GHIDRA_CHECKPOINT_DIR || cfg.checkpointDir) : null;
  say(`=== serve start === entry=${entry} ghidra=${ghidra || '未探测'} java=${java || '未探测'}${ckpt ? ' ckpt=' + ckpt : ''}`);

  const child = spawn(nodeFor({ nodeExe: cfg.nodeExe }), [entry, '--mcp'], {
    env: {
      ...process.env,
      ...(ghidra ? { GHIDRA_INSTALL_DIR: ghidra } : {}),
      ...(java ? { JAVA_HOME: java } : {}),
      ...(ckpt ? { REA_GHIDRA_CHECKPOINT_DIR: ckpt } : {}),
      REA_GHIDRA_STARTUP_TIMEOUT_MS: process.env.REA_GHIDRA_STARTUP_TIMEOUT_MS || '1800000',
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const pending = new Map();
  let nextId = 1;
  let toolsCache = null;
  let lastUsed = Date.now();
  let inflight = 0;

  readline.createInterface({ input: child.stdout }).on('line', (line) => {
    const s = line.trim();
    if (!s) return;
    let msg;
    try { msg = JSON.parse(s); } catch { return; }
    if (msg.id !== undefined && pending.has(msg.id)) {
      pending.get(msg.id)(msg);
      pending.delete(msg.id);
    }
  });
  child.stderr.on('data', (d) => { const s = d.toString().trim(); if (s) say('[stderr] ' + s.slice(0, 400)); });
  child.on('exit', (code) => { say('MCP 子进程退出 code=' + code); process.exit(0); });

  const send = (o) => child.stdin.write(JSON.stringify(o) + '\n');
  const request = (o, timeoutMs = 1800000) => new Promise((resolve, reject) => {
    const id = nextId++;
    const t = setTimeout(() => { pending.delete(id); reject(new Error('timeout')); }, timeoutMs);
    pending.set(id, (m) => { clearTimeout(t); resolve(m); });
    send({ ...o, id });
  });

  const ready = (async () => {
    const init = await request({
      jsonrpc: '2.0', method: 'initialize',
      params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'rea-fast', version: '2.0.0' } },
    }, 180000);
    send({ jsonrpc: '2.0', method: 'notifications/initialized' });
    say('handshake ok, server=' + JSON.stringify(init.result?.serverInfo));
    const list = await request({ jsonrpc: '2.0', method: 'tools/list', params: {} }, 180000);
    toolsCache = (list.result?.tools || []).map((t) => ({ name: t.name, description: t.description }));
    say('tools loaded: ' + toolsCache.length);
    return true;
  })().catch((e) => { say('handshake FAIL: ' + e.message); process.exit(1); });

  const server = http.createServer(async (req, res) => {
    lastUsed = Date.now();
    const url = new URL(req.url, 'http://127.0.0.1');
    const json = (code, obj) => {
      res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(obj));
    };
    const bodyOf = () => new Promise((resolve) => { let d = ''; req.on('data', (c) => (d += c)); req.on('end', () => resolve(d)); });

    try {
      if (url.pathname === '/health') {
        return json(200, {
          ok: true, pid: process.pid, tools: toolsCache ? toolsCache.length : 0,
          uptime_s: Math.round(process.uptime()), idle_s: Math.round((Date.now() - lastUsed) / 1000),
          platform: process.platform, port,
        });
      }
      if (url.pathname === '/tools') {
        await ready;
        const q = (url.searchParams.get('q') || '').toLowerCase();
        const list = q ? toolsCache.filter((t) => t.name.toLowerCase().includes(q)) : toolsCache;
        return json(200, { count: list.length, tools: list.map((t) => t.name) });
      }
      if (url.pathname === '/schema') {
        await ready;
        const name = url.searchParams.get('name');
        const list = await request({ jsonrpc: '2.0', method: 'tools/list', params: {} }, 180000);
        const t = (list.result?.tools || []).find((x) => x.name === name);
        return json(t ? 200 : 404, t || { error: 'not found' });
      }
      if (url.pathname === '/call' && req.method === 'POST') {
        const p = JSON.parse((await bodyOf()) || '{}');
        if (!p.name) return json(400, { error: 'need name' });
        await ready;
        inflight++;
        const t0 = Date.now();
        say('call ' + p.name + ' args=' + JSON.stringify(p.arguments || {}).slice(0, 200));
        const r = await request(
          { jsonrpc: '2.0', method: 'tools/call', params: { name: p.name, arguments: p.arguments || {} } },
          Number(p.timeoutMs || 1800000)
        );
        inflight--;
        const ms = Date.now() - t0;
        say('done ' + p.name + ' in ' + ms + 'ms');
        return json(200, { ok: !r.error, ms, result: r.result ?? null, error: r.error ?? null });
      }
      if (url.pathname === '/shutdown') {
        say('shutdown requested');
        json(200, { ok: true });
        child.kill();
        return setTimeout(() => process.exit(0), 300);
      }
      return json(404, { error: 'unknown endpoint' });
    } catch (e) {
      inflight = Math.max(0, inflight - 1);
      say('ERR ' + e.message);
      return json(500, { ok: false, error: e.message });
    }
  });

  // 端口被占时顺延，避免服务起不来
  const listen = (p, tries = 5) => new Promise((resolve, reject) => {
    const onErr = (e) => {
      server.removeListener('error', onErr);
      if (e.code === 'EADDRINUSE' && tries > 0) resolve(listen(p + 1, tries - 1));
      else reject(e);
    };
    server.once('error', onErr);
    server.listen(p, '127.0.0.1', () => resolve(p));
  });

  listen(port).then((p) => {
    say('listening 127.0.0.1:' + p + ' idle=' + idleMs + 'ms');
    if (p !== port) say('[!] 端口 ' + port + ' 被占，改用 ' + p + '（config.json 里可固定 servePort）');
  }).catch((e) => { say('[!] 监听失败: ' + e.message); process.exit(1); });

  setInterval(() => {
    if (inflight > 0) return;
    if (Date.now() - lastUsed > idleMs) {
      say('idle timeout, releasing session');
      child.kill();
      process.exit(0);
    }
  }, 30000);

  return 0;
}

export async function shutdown(conf) {
  try { return await httpJson(conf.servePort, '/shutdown', 'POST', {}, 5000); } catch { return null; }
}

export function pidAlive(port) {
  return new Promise((resolve) => {
    const s = net.connect({ port, host: '127.0.0.1' });
    s.once('connect', () => { s.destroy(); resolve(true); });
    s.once('error', () => resolve(false));
    s.setTimeout(600, () => { s.destroy(); resolve(false); });
  });
}
