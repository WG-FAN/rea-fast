// 依赖与路径探测 —— 零配置：能自动发现的全自动，发现不了就如实标缺
// 只有 Node 标准库，Windows / Linux / macOS 同一份
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const IS_WIN = process.platform === 'win32';
export const IS_MAC = process.platform === 'darwin';
export const SCRIPTS = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
export const SKILL_ROOT = path.dirname(SCRIPTS);
export const CFG_PATH = path.join(SCRIPTS, 'config.json');

const exists = (p) => { try { return !!p && fs.existsSync(p); } catch { return false; } };

export function readCfg() {
  try { return JSON.parse(fs.readFileSync(CFG_PATH, 'utf8')); } catch { return {}; }
}
export function writeCfg(obj) {
  fs.writeFileSync(CFG_PATH, JSON.stringify(obj, null, 2) + '\n', 'utf8');
}

// REA 7.x 的 node 门槛：22.x ≥ 22.23.4、24.x ≥ 24.22.1、26.12.1+、或更高主版本
export function nodeOk(v) {
  if (!v) return false;
  const [a, b, c] = v.split('.').map(Number);
  if (![a, b, c].every(Number.isFinite)) return false;
  if (a > 26) return true;
  if (a === 26) return b > 12 || (b === 12 && c >= 1);
  if (a === 24) return b > 22 || (b === 22 && c >= 1);
  if (a === 22) return b > 23 || (b === 23 && c >= 4);
  return false;
}

const cmpVer = (x, y) => {
  const p = x.split('.').map(Number), q = y.split('.').map(Number);
  for (let i = 0; i < 3; i++) if ((p[i] || 0) !== (q[i] || 0)) return (p[i] || 0) - (q[i] || 0);
  return 0;
};

function nodeVersionOf(exe) {
  try {
    return execFileSync(exe, ['-v'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 8000 })
      .trim().replace(/^v/, '');
  } catch { return null; }
}

function nodeCandidates() {
  const cfg = readCfg();
  const list = [cfg.nodeExe, process.execPath];
  if (IS_WIN) {
    const pf = process.env.ProgramFiles || 'C:\\Program Files';
    const pf86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
    const local = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    list.push(
      path.join(pf, 'nodejs', 'node.exe'),
      path.join(local, 'Programs', 'nodejs', 'node.exe'),
      'C:\\Tools\\nodejs\\node.exe',
      path.join(pf86, 'nodejs', 'node.exe')
    );
  } else {
    list.push('/usr/bin/node', '/usr/local/bin/node', '/opt/homebrew/bin/node',
      path.join(os.homedir(), '.npm-global', 'bin', 'node'));
  }
  try {
    const which = IS_WIN ? 'where.exe' : 'which';
    const out = execFileSync(which, ['node'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).split(/\r?\n/);
    for (const l of out) if (l.trim()) list.push(l.trim());
  } catch { /* PATH 里没有 node，正常 */ }
  return [...new Set(list.filter(Boolean))];
}

// 择优：先给第一个过门槛的；都不达标就留版本最高的，并标 unsupported
function pickNode() {
  let best = null;
  const seen = new Set();
  for (const p of nodeCandidates()) {
    if (seen.has(p) || !exists(p)) continue;
    seen.add(p);
    const v = nodeVersionOf(p);
    if (!v) continue;
    if (!best) best = { exe: p, version: v, ok: nodeOk(v) };
    if (nodeOk(v)) return { exe: p, version: v, ok: true };
    if (cmpVer(v, best.version) > 0) best = { exe: p, version: v, ok: false };
  }
  return best || { exe: process.execPath, version: process.versions.node, ok: nodeOk(process.versions.node) };
}

function reaCandidates(nodeExe, deep) {
  const cfg = readCfg();
  const rel = ['rea-agents', 'scripts', 'rea.mjs'];
  const list = [process.env.REA_ENTRY, cfg.reaEntry];
  const nd = path.dirname(nodeExe);
  list.push(path.join(nd, 'node_modules', ...rel));
  list.push(path.join(path.dirname(nd), 'node_modules', ...rel));
  if (IS_WIN) {
    const appdata = process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming');
    list.push(path.join(appdata, 'npm', 'node_modules', ...rel));
    list.push('C:\\Tools\\nodejs\\node_modules\\rea-agents\\scripts\\rea.mjs');
  } else {
    list.push('/usr/lib/node_modules/rea-agents/scripts/rea.mjs');
    list.push('/usr/local/lib/node_modules/rea-agents/scripts/rea.mjs');
    list.push(path.join(os.homedir(), '.npm-global', 'lib', 'node_modules', ...rel));
    // nvm / fnm 布局：取任意已装版本
    for (const root of [path.join(os.homedir(), '.nvm', 'versions', 'node'), path.join(os.homedir(), '.local', 'share', 'fnm', 'node-versions')]) {
      try {
        for (const v of fs.readdirSync(root)) {
          list.push(path.join(root, v, 'lib', 'node_modules', ...rel));
          list.push(path.join(root, v, 'installation', 'lib', 'node_modules', ...rel));
        }
      } catch { /* 没装 nvm */ }
    }
  }
  if (deep) {
    try {
      const npm = IS_WIN ? path.join(path.dirname(nodeExe), 'npm.cmd') : 'npm';
      const root = execFileSync(npm, ['root', '-g'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 20000 }).trim();
      if (root) list.push(path.join(root, 'rea-agents', 'scripts', 'rea.mjs'));
    } catch { /* npm 不可用 */ }
  }
  return list.filter(Boolean);
}

function globDirs(bases, prefixes) {
  const out = [];
  for (const base of bases) {
    if (!base || !exists(base)) continue;
    try {
      for (const name of fs.readdirSync(base)) {
        if (prefixes.some((p) => name.toLowerCase().startsWith(p))) out.push(path.join(base, name));
      }
    } catch { /* 无权限，跳过 */ }
  }
  return out;
}

function pickGhidraDir() {
  const cfg = readCfg();
  const direct = [process.env.GHIDRA_INSTALL_DIR, cfg.ghidraDir];
  for (const d of direct) if (d && exists(path.join(d, 'support', 'analyzeHeadless')) || d && exists(path.join(d, 'support', 'analyzeHeadless.bat'))) return d;
  for (const d of direct) if (d && exists(d)) return d;
  const home = os.homedir();
  const bases = IS_WIN
    ? ['C:\\Tools', process.env.ProgramFiles || 'C:\\Program Files', 'C:\\', path.join(home, 'Tools')]
    : ['/opt', path.join(home, 'tools'), path.join(home, 'Tools'), '/usr/local'];
  const found = globDirs(bases, ['ghidra']);
  return found.find((d) => exists(path.join(d, 'support', 'analyzeHeadless')) || exists(path.join(d, 'support', 'analyzeHeadless.bat'))) || found[0] || null;
}

function javaMajor(home) {
  const exe = path.join(home, 'bin', IS_WIN ? 'java.exe' : 'java');
  if (!exists(exe)) return null;
  // java -version 把版本写到 stderr，必须两路都收
  const r = spawnSync(exe, ['-version'], { encoding: 'utf8', timeout: 15000 });
  const text = String(r.stdout || '') + String(r.stderr || '');
  const m = /version "(\d+)(?:\.(\d+))?/.exec(text);
  if (!m) return null;
  const major = Number(m[1]) === 1 ? Number(m[2]) : Number(m[1]);
  return Number.isFinite(major) ? major : null;
}

// REA 7.2.0 起要求 JDK 25+（21 会 provider_unavailable）
function pickJavaHome() {
  const cfg = readCfg();
  const home = os.homedir();
  const cands = [process.env.JAVA_HOME, cfg.javaHome];
  if (IS_WIN) {
    const pf = process.env.ProgramFiles || 'C:\\Program Files';
    cands.push(...globDirs([path.join(pf, 'Zulu')], ['zulu']));
    cands.push(...globDirs([path.join(pf, 'Java')], ['jdk', 'jre']));
    cands.push(...globDirs([path.join(pf, 'Microsoft')], ['jdk']));
    cands.push(...globDirs(['C:\\Tools'], ['jdk', 'zulu']));
  } else {
    cands.push(...globDirs(['/usr/lib/jvm'], ['jdk', 'java', 'temurin', 'zulu']));
    cands.push(...globDirs([path.join(home, 'tools')], ['jdk', 'zulu']));
    cands.push(...globDirs([path.join(home, 'tools')], ['rea-']).map((d) => path.join(d, 'bin')).flatMap((d) => globDirs([d], ['jdk'])));
    const sdkman = path.join(home, '.sdkman', 'candidates', 'java');
    if (fs.existsSync(sdkman)) cands.push(...globDirs([sdkman], ['']));
  }
  let fallback = null;
  for (const c of cands) {
    if (!c || !exists(c)) continue;
    const major = javaMajor(c);
    if (major === null) continue;
    if (major >= 25) return c;
    if (!fallback) fallback = c;
  }
  return fallback;
}

function samplesRootOf() {
  const cfg = readCfg();
  let root = cfg.samplesRoot;
  if (!root) {
    const docs = path.join(os.homedir(), 'Documents');
    root = IS_WIN ? path.join(docs, 'rea-samples') : path.join(os.homedir(), 'rea-samples');
  }
  try { fs.mkdirSync(root, { recursive: true }); } catch { /* 建不了就交给调用方报错 */ }
  return root;
}

function portOpen(port, host = '127.0.0.1') {
  return new Promise((resolve) => {
    const s = net.connect({ port, host });
    const done = (v) => { try { s.destroy(); } catch { } resolve(v); };
    s.setTimeout(700);
    s.once('connect', () => done(true));
    s.once('timeout', () => done(false));
    s.once('error', () => done(false));
  });
}

async function healthOf(port) {
  try {
    const r = await fetch(`http://127.0.0.1:${port}/health`, { signal: AbortSignal.timeout(1500) });
    return await r.json();
  } catch { return null; }
}

async function pickPort() {
  const cfg = readCfg();
  let port = Number(cfg.servePort) || 9471;
  for (let i = 0; i < 20; i++, port++) {
    if (!(await portOpen(port))) return port;
    const h = await healthOf(port);            // 被占但已是我们自己的服务 → 沿用
    if (h && h.ok) return port;
  }
  return port;
}

export async function detect({ deep = false } = {}) {
  const node = pickNode();
  const cfg = readCfg();
  const reaList = reaCandidates(node.exe, deep);
  const reaEntry = reaList.find((p) => exists(p)) || null;
  const ghidraDir = pickGhidraDir();
  const javaHome = pickJavaHome();
  const javaVer = javaHome ? javaMajor(javaHome) : null;
  const port = await pickPort();

  const missing = [];
  if (!node.exe) missing.push('node');
  else if (!node.ok) missing.push('node-version');
  if (!reaEntry) missing.push('rea-agents');
  if (!ghidraDir) missing.push('ghidra');
  if (!javaHome) missing.push('jdk');
  else if (javaVer !== null && javaVer < 25) missing.push('jdk-version');

  return {
    platform: process.platform,
    nodeExe: node.exe,
    nodeVersion: node.version,
    nodeSupported: node.ok,
    reaEntry,
    ghidraDir,
    javaHome,
    javaMajor: javaVer,
    samplesRoot: samplesRootOf(),
    servePort: port,
    serveTask: cfg.serveTask || 'REA_Serve',
    metadataByteLimit: Number(cfg.metadataByteLimit) || 67108864,
    typeBatchSize: Number(cfg.typeBatchSize) || 20,
    missing,
    core: !missing.some((m) => m === 'node' || m === 'node-version' || m === 'rea-agents'),
    native: !missing.some((m) => m === 'ghidra' || m === 'jdk' || m === 'jdk-version'),
  };
}

// 写回探测结果，让 serve / 计划任务起来时不必再猜一遍
export function persist(conf) {
  const cfg = readCfg();
  const next = {
    ...cfg,
    nodeExe: conf.nodeExe,
    reaEntry: conf.reaEntry,
    ghidraDir: conf.ghidraDir || cfg.ghidraDir || '',
    javaHome: conf.javaHome || cfg.javaHome || '',
    samplesRoot: conf.samplesRoot,
    servePort: conf.servePort,
    serveTask: conf.serveTask,
    metadataByteLimit: conf.metadataByteLimit,
    typeBatchSize: conf.typeBatchSize,
  };
  writeCfg(next);
  return next;
}
