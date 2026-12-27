// L2 侦察（.NET）：类型清单 + 命名空间分布 + 分批定向取成员
// 两个硬约束：detail=summary 不含类型行；全量 members 必然 coverage=partial（64 MB 元数据表示上限）
import fs from 'node:fs';
import path from 'node:path';
import { callTool } from './mcp.mjs';
import { sha256File } from './probe.mjs';

function nsOf(fullName) {
  const i = fullName.lastIndexOf('.');
  return i > 0 ? fullName.slice(0, i) : '(全局)';
}

export async function inventory(conf, file, { fresh = false, quiet = false } = {}) {
  const full = path.resolve(file);
  const sha = sha256File(full);
  const outDir = path.join(conf.samplesRoot, sha.slice(0, 12).toLowerCase());
  fs.mkdirSync(outDir, { recursive: true });
  const typesFile = path.join(outDir, 'types-all.json');

  if (!fresh && fs.existsSync(typesFile)) {
    try {
      const cached = JSON.parse(fs.readFileSync(typesFile, 'utf8'));
      if (Array.isArray(cached) && cached.length) {
        if (!quiet) console.log(`复用清单: ${typesFile}（${cached.length} 个类型）`);
        return { names: cached, outDir, typesFile, reused: true, reported: cached.length };
      }
    } catch { /* 缓存坏了就重取 */ }
  }

  if (!quiet) console.log('取类型清单（summary → 翻页 types）...');
  const t0 = Date.now();
  const sum = await callTool(conf, 'inspect_managed_members', { path: full, detail: 'summary' }, 600000);
  const nr = sum.json?.normalized_result;
  if (!nr) throw new Error('返回缺 normalized_result');
  const parent = nr.parent_evidence_id;
  if (!parent) throw new Error('拿不到 parent_evidence_id');
  const reported = nr.summary?.reported_counts?.types ?? null;
  if (!quiet) console.log(`父证据: ${parent}   类型总数: ${reported}   元数据状态: ${nr.summary?.metadata?.status}`);

  const names = [];
  let off = 0, pages = 0;
  const limit = 200;
  for (;;) {
    const pg = await callTool(conf, 'inspect_analysis_view', {
      source: { kind: 'retained-evidence', evidence_id: parent },
      view: { kind: 'managed-members', collection: 'types', offset: off, limit },
    }, 600000);
    const r = pg.json?.normalized_result;
    const rows = r?.page?.rows;
    if (!rows || !rows.length) break;
    for (const row of rows) if (row.full_name) names.push(row.full_name);
    pages++;
    const cov = r.coverage || {};
    if (cov.exhausted || !cov.next_offset) break;
    off = cov.next_offset;
    if (pages > 200) break;
  }

  fs.writeFileSync(typesFile, JSON.stringify(names, null, 2), 'utf8');
  if (!quiet) console.log(`类型数: ${names.length}   翻页: ${pages}   用时 ${((Date.now() - t0) / 1000).toFixed(1)} 秒`);
  return { names, outDir, typesFile, reused: false, reported, pages };
}

export function namespaceDistribution(names, top = 15) {
  const m = new Map();
  for (const n of names) {
    const k = nsOf(n);
    m.set(k, (m.get(k) || 0) + 1);
  }
  return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, top).map(([ns, count]) => ({ ns, count }));
}

export async function members(conf, file, { match, batch = 0, limit = 0 } = {}) {
  const full = path.resolve(file);
  const inv = await inventory(conf, full);
  const size = batch || conf.typeBatchSize;

  let sel = inv.names;
  if (match) {
    const re = new RegExp(match);
    sel = inv.names.filter((n) => re.test(n));
  }
  if (limit > 0) sel = sel.slice(0, limit);
  if (!sel.length) return { ...inv, selected: [], summary: [] };

  console.log(`\n=== 定向模式 '${match || '(全部)'}' 命中 ${sel.length} 个类型，批次大小 ${size} ===`);
  const summary = [];
  for (let i = 0, idx = 0; i < sel.length; i += size) {
    idx++;
    const chunk = sel.slice(i, i + size);
    const t0 = Date.now();
    let r;
    try {
      r = await callTool(conf, 'inspect_managed_members', { path: full, type_names: chunk, detail: 'complete' }, 900000);
    } catch (e) {
      console.log(`批次 ${idx} 失败: ${e.message}`);
      continue;
    }
    const bf = path.join(inv.outDir, `members-batch-${String(idx).padStart(2, '0')}.json`);
    fs.writeFileSync(bf, JSON.stringify(r.json, null, 2), 'utf8');
    const nr = r.json?.normalized_result;
    const cov = nr?.coverage?.state || 'n/a';
    const list = Array.isArray(nr?.methods) ? nr.methods : [];
    console.log(`批次 ${idx}: ${chunk.length} 个类型  coverage=${cov}  方法行=${list.length}  ${((Date.now() - t0) / 1000).toFixed(1)} 秒  -> ${path.basename(bf)}`);
    for (const t of chunk) {
      const ms = list.filter((m) => m.declaring_type === t).map((m) => m.name);
      summary.push({ type: t, coverage: cov, method_count: ms.length, methods: ms });
    }
  }

  const sumFile = path.join(inv.outDir, 'members-summary.json');
  fs.writeFileSync(sumFile, JSON.stringify(summary, null, 2), 'utf8');
  console.log('');
  console.log('=== 方法数摘要 ===');
  for (const s of [...summary].sort((a, b) => b.method_count - a.method_count).slice(0, 30)) {
    console.log(`${String(s.method_count).padStart(5)}  ${s.type}`);
  }
  console.log('');
  console.log(`已落盘: ${sumFile}`);
  return { ...inv, selected: sel, summary, sumFile };
}
