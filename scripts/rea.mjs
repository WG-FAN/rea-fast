#!/usr/bin/env node
// REA 极速版统一入口 —— 一份代码，Windows / Linux / macOS 同一套
// 用法：node rea.mjs <命令> ...
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { detect, persist, IS_WIN, SKILL_ROOT } from './lib/config.mjs';
import { probeFile, renderProbe } from './lib/probe.mjs';
import { sweepFs, renderFs, sweepStrings, renderStrings } from './lib/scan.mjs';
import { peView, renderPeView } from './lib/peview.mjs';
import { inventory, namespaceDistribution, members } from './lib/managed.mjs';
import { callTool, listTools, toolSchema, health, ensureServer, registerService, serviceKind, runServe, shutdown, logPath } from './lib/mcp.mjs';

const VERSION = '2.3.1';

function flags(argv, valueKeys = []) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const k = a.slice(2);
      if (valueKeys.includes(k)) out[k] = argv[++i];
      else out[k] = true;
    } else out._.push(a);
  }
  return out;
}

function usage() {
  return `REA 极速版 v${VERSION} —— 先判技术栈，再选路径

  node rea.mjs probe <文件> [--no-hash]        一条命令定型（技术栈 + 路由 + 下一步）
  node rea.mjs fs <路径> [--depth 6] [--top 40]  L0 目录 / 旁路文件 / 文件头真实类型
  node rea.mjs strings <文件> [--min 6] [--regex 正则] [--context 60] [--all]  L1 字符串分类（ASCII + GBK + UTF-16 中文）
  node rea.mjs pe <文件> [--json]              L1.5 PE 结构：节区搬空 / 资源 / 版本信息 / 导出 / 内嵌 PE
  node rea.mjs types <文件> [--match 正则] [--batch 20] [--limit N] [--fresh]  L2 .NET 类型与方法
  node rea.mjs ask <工具> ['{"json":参数}']     直调任一 REA 工具（服务不在就自动拉起）
  node rea.mjs ask --health | --tools [词] | --schema <工具>
  node rea.mjs doctor [--human]                我现在能干什么（一行 JSON，退出码 0/3）
  node rea.mjs install [--check] [--json] [--deps --yes]   就绪安装 / 体检 / 补依赖
  node rea.mjs serve                           前台跑常驻会话（一般由服务注册器拉起）
  node rea.mjs stop                            释放常驻会话
`;
}

function emitJson(obj) { process.stdout.write(JSON.stringify(obj) + '\n'); }

function levelOf(conf, tools) {
  if (!conf.core) return 'l0l1-only';
  if (tools > 0 && conf.native) return 'full';
  if (tools > 0) return 'l2';
  return 'l2-cold';
}

function hintOf(level) {
  switch (level) {
    case 'full': return '全能力：L0/L1/L2/L3 均可用';
    case 'l2': return '元数据可用（L2），原生反编译需 Ghidra + JDK 25';
    case 'l2-cold': return '依赖齐全但会话未起：跑 node rea.mjs install 拉起';
    default: return '只有 L0/L1：跑 node rea.mjs install --deps --yes 补装';
  }
}

async function cmdDoctor(argv) {
  const f = flags(argv);
  const conf = await detect({ deep: true });
  const h = await health(conf.servePort, 2000);
  const tools = h && h.ok ? Number(h.tools) || 0 : 0;
  const level = levelOf(conf, tools);
  const row = {
    ok: level !== 'l0l1-only', level, tools, port: conf.servePort, missing: conf.missing,
    hint: hintOf(level), platform: conf.platform, node: conf.nodeExe, node_version: conf.nodeVersion,
    rea: conf.reaEntry, ghidra: conf.ghidraDir, java: conf.javaHome, java_major: conf.javaMajor,
    samples: conf.samplesRoot, service: serviceKind(),
  };
  if (f.human) {
    console.log(`等级    ${level}`);
    console.log(`平台    ${conf.platform} / 服务注册 ${serviceKind()}`);
    console.log(`node    ${conf.nodeExe} v${conf.nodeVersion}${conf.nodeSupported ? '' : '  ← 低于 REA 门槛'}`);
    console.log(`rea     ${conf.reaEntry || '缺'}`);
    console.log(`ghidra  ${conf.ghidraDir || '缺（只影响原生样本）'}`);
    console.log(`JDK     ${conf.javaHome ? `${conf.javaHome} (${conf.javaMajor})` : '缺（只影响原生样本）'}`);
    console.log(`会话    ${tools > 0 ? `在线 tools=${tools} port=${conf.servePort}` : '未运行'}`);
    console.log(`产物    ${conf.samplesRoot}`);
    if (conf.missing.length) console.log(`缺      ${conf.missing.join(', ')}`);
    console.log(`建议    ${hintOf(level)}`);
  } else emitJson(row);
  return level === 'l0l1-only' ? 3 : 0;
}

function installPlan(conf, { withGhidra }) {
  const plan = [];
  if (conf.missing.includes('node') || conf.missing.includes('node-version')) {
    plan.push(IS_WIN ? 'node LTS → winget install --id OpenJS.NodeJS.LTS -e' : 'node 22.23.4+ / 24.22.1+ → 用 nvm 或系统包管理器升级');
  }
  if (conf.missing.includes('rea-agents')) plan.push('rea-agents → npm i -g rea-agents');
  if (withGhidra) {
    if (conf.missing.includes('jdk') || conf.missing.includes('jdk-version')) {
      plan.push(IS_WIN
        ? 'JDK 25 → winget install --id Azul.Zulu.25.JDK -e'
        : 'JDK 25 → curl -L https://api.adoptium.net/v3/binary/latest/25/ga/linux/x64/jdk/hotspot/normal/eclipse -o jdk25.tgz && tar xzf jdk25.tgz -C ~/tools');
    }
    if (conf.missing.includes('ghidra')) {
      plan.push('Ghidra 12.x → https://github.com/NationalSecurityAgency/ghidra/releases 下载 zip 解压到 ~/tools 或 C:\\Tools');
    }
  }
  return plan;
}

async function cmdInstall(argv) {
  const f = flags(argv);
  let conf = await detect({ deep: true });
  const wantJson = !!f.json;

  if (f.check) return cmdDoctor(argv);

  if (f.deps) {
    const plan = installPlan(conf, { withGhidra: !!f['with-ghidra'] });
    if (!plan.length) { console.log('没有需要安装的依赖。'); return 0; }
    console.log('=== 将要执行 ===');
    for (const p of plan) console.log('  · ' + p);
    if (!f.yes) { console.log('\n未带 --yes，未做任何改动。确认后重跑：node rea.mjs install --deps --yes'); return 4; }
    if (conf.missing.includes('rea-agents') || conf.missing.includes('node') || conf.missing.includes('node-version')) {
      const npm = IS_WIN ? 'npm.cmd' : 'npm';
      console.log('安装 rea-agents...');
      const r = spawnSync(npm, ['i', '-g', 'rea-agents'], { stdio: 'inherit', shell: IS_WIN });
      if (r.status !== 0) { console.log('[!] npm 安装失败，请手动执行 npm i -g rea-agents'); }
    }
    if (IS_WIN && f['with-ghidra'] && (conf.missing.includes('jdk') || conf.missing.includes('jdk-version'))) {
      console.log('安装 JDK 25（winget）...');
      spawnSync('winget', ['install', '--id', 'Azul.Zulu.25.JDK', '-e', '--silent',
        '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity'], { stdio: 'inherit' });
    }
    if (!IS_WIN && f['with-ghidra']) {
      console.log('\n[!] Linux 的 JDK / Ghidra 不做自动下载（体积大、源不确定）。按上面两条命令手动装，装完重跑 install。');
    }
    conf = await detect({ deep: true });
    if (wantJson) emitJson({ ok: conf.core, phase: 'install-deps', missing: conf.missing });
    else console.log(`补装后：缺 ${conf.missing.length ? conf.missing.join(', ') : '无'}`);
  }

  if (!conf.core) {
    console.log('=== 依赖自检 ===');
    console.log('  缺: ' + conf.missing.join(', '));
    console.log('');
    console.log('[!] node 或 rea CLI 不可用，L2 能力跳过。L0/L1（fs / strings / probe）照常可用。');
    console.log('    需要 L2 时：node rea.mjs install --deps --yes');
    if (wantJson) emitJson({ ok: false, phase: 'degraded', missing: conf.missing });
    return 3;
  }

  persist(conf);                     // 先写回，计划任务起来时才有入口可读
  const reg = registerService(conf);
  console.log(`[服务注册] ${reg.kind} —— ${reg.detail}`);
  const h = await ensureServer(conf, { quiet: false });

  const tools = h ? Number(h.tools) || 0 : 0;
  const level = levelOf(conf, tools);
  if (wantJson) {
    emitJson({
      ok: level !== 'l0l1-only', phase: 'ready', level, tools, port: conf.servePort,
      service: reg.kind, missing: conf.missing, node: conf.nodeExe, rea: conf.reaEntry,
      ghidra: conf.ghidraDir, java: conf.javaHome, samples: conf.samplesRoot, skill: SKILL_ROOT,
    });
  } else {
    console.log(`就绪: level=${level} tools=${tools} port=${conf.servePort}`);
    if (!h) {
      console.log('[!] 会话未就绪，日志尾部：');
      try {
        const tail = fs.readFileSync(logPath(), 'utf8').trim().split(/\r?\n/).slice(-15);
        for (const l of tail) console.log('    ' + l);
      } catch { console.log('    （还没有日志）'); }
      console.log('    L0/L1 不受影响。');
    }
    console.log(`技能目录 ${SKILL_ROOT}`);
  }
  return reg.ok || h ? (level === 'l0l1-only' ? 3 : 0) : 1;
}

async function cmdAsk(argv) {
  const conf = await detect({ deep: false });
  const a = argv[0];
  if (!a) { console.log(usage()); return 1; }
  if (a === '--health') { console.log(JSON.stringify(await health(conf.servePort, 3000), null, 2)); return 0; }
  if (a === '--tools') { console.log(JSON.stringify(await listTools(conf, argv[1] || ''), null, 2)); return 0; }
  if (a === '--schema') { console.log(JSON.stringify(await toolSchema(conf, argv[1] || ''), null, 2)); return 0; }

  let args = {};
  if (argv[1]) {
    try { args = JSON.parse(argv[1]); } catch (e) {
      process.stderr.write(`[!] 参数不是合法 JSON: ${e.message}\n`);
      return 2;
    }
  }
  const t0 = Date.now();
  const r = await callTool(conf, a, args);
  process.stderr.write(`[*] ${a} 用时 ${((Date.now() - t0) / 1000).toFixed(1)} 秒\n`);
  console.log(r.text);
  return 0;
}

async function main() {
  const [, , cmd, ...rest] = process.argv;
  if (!cmd || cmd === '-h' || cmd === '--help' || cmd === 'help') { console.log(usage()); return 0; }
  if (cmd === '--version' || cmd === 'version') { console.log('rea-fast ' + VERSION); return 0; }

  if (cmd === 'serve') return await runServe();

  if (cmd === 'doctor') return cmdDoctor(rest);
  if (cmd === 'install') return cmdInstall(rest);
  if (cmd === 'ask') return cmdAsk(rest);

  const conf = await detect({ deep: false });

  if (cmd === 'stop') {
    const r = await shutdown(conf);
    console.log(r ? '会话已释放' : '会话不在运行');
    return 0;
  }

  if (cmd === 'probe') {
    const f = flags(rest);
    const target = f._[0];
    if (!target) { console.error('用法: node rea.mjs probe <文件>'); return 1; }
    const r = probeFile(target, conf, { noHash: !!f['no-hash'] });
    if (f.json) emitJson(r); else console.log(renderProbe(r));
    return 0;
  }

  if (cmd === 'fs') {
    const f = flags(rest, ['depth', 'top']);
    const target = f._[0];
    if (!target) { console.error('用法: node rea.mjs fs <路径>'); return 1; }
    const r = sweepFs(target, conf, { maxDepth: Number(f.depth) || 6, topN: Number(f.top) || 40 });
    if (f.json) emitJson({ root: r.root, files: r.files.length, main: r.mainInfo, artifact: r.outFile });
    else console.log(renderFs(r));
    return 0;
  }

  if (cmd === 'strings') {
    const f = flags(rest, ['min', 'regex', 'context']);
    const target = f._[0];
    if (!target) { console.error('用法: node rea.mjs strings <文件>'); return 1; }
    if (fs.statSync(path.resolve(target)).isDirectory()) {
      console.error('strings 需要具体文件，不是目录（目录请用 fs 子命令）');
      return 1;
    }
    const t0 = Date.now();
    const r = sweepStrings(target, conf, {
      minLen: Number(f.min) || 6, regex: f.regex || '', context: Number(f.context) || 60,
      all: !!f.all, includeNoise: !!f.noise,
    });
    const ms = Date.now() - t0;
    if (f.json) emitJson({ file: r.file, total: r.total, categories: Object.fromEntries(Object.entries(r.result).map(([k, v]) => [k, v.length])), artifact: r.outFile });
    else console.log(renderStrings(r, ms));
    return 0;
  }

  if (cmd === 'pe') {
    const f = flags(rest);
    const target = f._[0];
    if (!target) { console.error('用法: node rea.mjs pe <文件>'); return 1; }
    const r = peView(target, conf);
    if (f.json) emitJson(r); else console.log(renderPeView(r));
    return 0;
  }

  if (cmd === 'types') {
    const f = flags(rest, ['match', 'batch', 'limit']);
    const target = f._[0];
    if (!target) { console.error('用法: node rea.mjs types <文件>'); return 1; }
    const h = await health(conf.servePort, 2000);
    if (!h || !h.ok) {
      console.log('[!] 常驻会话不可用（服务未起 / 未装 / 服务注册缺失）');
      console.log('    → 本命令只负责 L2 元数据层，已跳过；其余层照常可用：');
      console.log('      · L0 目录与旁路文件：node rea.mjs fs <路径>（不需要 REA）');
      console.log('      · L1 硬编码字符串：node rea.mjs strings <文件>（不需要 REA）');
      console.log('    → 恢复 L2：node rea.mjs install');
      console.log('    → 退出码 0（能力降级，不是执行失败）');
      return 0;
    }
    if (f.match) {
      await members(conf, target, { match: f.match, batch: Number(f.batch) || 0, limit: Number(f.limit) || 0 });
    } else {
      const inv = await inventory(conf, target, { fresh: !!f.fresh });
      console.log('');
      console.log('=== 命名空间分布 ===');
      for (const n of namespaceDistribution(inv.names)) console.log(`${String(n.count).padStart(6)}  ${n.ns}`);
      console.log(`\n类型清单: ${inv.typesFile}（${inv.names.length} 个）`);
      console.log('（未指定 --match，仅完成清单与命名空间分布）');
    }
    return 0;
  }

  console.error(`未知命令: ${cmd}\n`);
  console.log(usage());
  return 1;
}

main().then((code) => { process.exitCode = code; }).catch((e) => {
  console.error('[!] ' + (e && e.message ? e.message : e));
  process.exitCode = 1;
});
