// 一条命令定型：这个目标是什么、逻辑在不在机器码里、该走哪条路
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import { parseBinary, peImports, entropyOf, magicOf, readHead } from './format.mjs';
import { SIGS, ROUTE_LABEL, PACK_FAMILY, classify, packerFamilyOf, isTextExt, looksLikeText } from './table.mjs';

const SCAN_CAP = 48 * 1024 * 1024;   // 特征扫描上限，超过只扫头部并在结果里标注

export function sha256File(file) {
  const h = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  try {
    const chunk = Buffer.alloc(1 << 20);
    let n;
    while ((n = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) h.update(chunk.subarray(0, n));
  } finally { fs.closeSync(fd); }
  return h.digest('hex');
}

function scanSigs(buf) {
  const ascii = buf.toString('latin1');
  let uni = '';
  try { uni = buf.toString('utf16le'); } catch { /* 奇数长度时会抛，忽略 */ }
  return { ascii, uni };
}

function escRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

// 单遍扫描：把整组令牌编成一条正则，对每个字符串只走一遍。
// 旧写法是每个令牌各做一次 includes（86 令牌 × 2 字符串 = 172 遍全串扫描），
// 在 48 MB 头上要 5 秒多；单遍后同一份判定只需 0.4 秒量级。
function collectTokens(s, re, set) {
  if (!s) return;
  re.lastIndex = 0;
  let m;
  while ((m = re.exec(s)) !== null) {
    set.add(m[0]);
    re.lastIndex = m.index + 1; // 起点逐个前移，避免长令牌吞掉相邻令牌
  }
}

function hitTokens(ascii, uni, sectionNames, tokens) {
  const inAscii = new Set();
  const inUni = new Set();
  if (tokens.length) {
    const re = new RegExp(tokens.slice().sort((x, y) => y.length - x.length).map(escRe).join('|'), 'g');
    collectTokens(ascii, re, inAscii);
    collectTokens(uni, re, inUni);
  }
  const hits = [];
  for (const t of tokens) {
    if (inAscii.has(t) || sectionNames.includes(t)) hits.push(t);
    else if (inUni.has(t)) hits.push(t + '(UTF-16)');
  }
  return hits;
}

function sectionEntropy(file, bin) {
  const out = [];
  let size;
  try { size = fs.statSync(file).size; } catch { return out; }
  const fd = fs.openSync(file, 'r');
  try {
    const list = bin.format === 'PE'
      ? bin.sections.map((s) => ({ name: s.name || '(无名)', off: s.rawPtr, len: s.rawSize }))
      : bin.sections.map((s) => ({ name: s.name || '(无名)', off: s.offset, len: s.size }));
    for (const s of list) {
      if (!s.len || s.len < 256 || s.len > 64 * 1024 * 1024 || s.off + s.len > size) continue;
      const b = Buffer.alloc(s.len);
      fs.readSync(fd, b, 0, s.len, s.off);
      out.push({ name: s.name, entropy: entropyOf(b) });
    }
  } catch { /* 读不到就跳过，不影响判定 */ } finally { fs.closeSync(fd); }
  return out;
}

// 壳尾部载荷：PE 节区之外的部分就是安装器/自解压塞进去的真身
function overlayInfo(file, bin, size) {
  const out = { bytes: 0, ratio: 0, sectionBytes: 0, selfExtract: false };
  if (bin.format !== 'PE' || !bin.sections || !bin.sections.length) return out;
  let end = 0;
  for (const s of bin.sections) {
    const e = (s.rawPtr || 0) + (s.rawSize || 0);
    if (e > end) end = e;
  }
  out.sectionBytes = end;
  if (size > end) {
    out.bytes = size - end;
    out.ratio = out.bytes / size;
  }
  // 阈值取宽一点：>4 MB 且超过文件一半，才当"载荷型"而不是普通附加签名/资源
  out.selfExtract = out.bytes > 4 * 1024 * 1024 && out.ratio > 0.5;
  return out;
}

const CONTAINER_KIND = [
  [/Inno Setup Setup Data \(|Inno Setup Messages \(|InnoSetupLdrWindow/, 'Inno Setup'],
  [/Nullsoft Install System|Nullsoft\.NSIS|NSIS Error/, 'NSIS'],
  [/7zS\.sfx|7zSD\.sfx|;!@Install@!UTF-8!/, '7z SFX'],
  [/InstallShield|ISSetupStream/, 'InstallShield'],
  [/\.wixburn|wixburn:/, 'WiX Burn'],
];

function containerKindOf(buf, hits) {
  const kinds = [];
  const joined = hits.container.join(' ');
  for (const [re, name] of CONTAINER_KIND) if (re.test(joined)) kinds.push(name);
  // 魔数兜底：这几类光靠字符串不可靠
  const magic = (bytes) => bytes.every((b, i) => buf[i] === b);
  if (magic([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07])) kinds.push('RAR SFX');
  if (magic([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) kinds.push('MSI (OLE 复合文档)');
  if (magic([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) kinds.push('7z');
  return [...new Set(kinds)];
}

export function probeFile(file, conf, opts = {}) {
  const abs = path.resolve(file);
  const st = fs.statSync(abs);
  if (st.isDirectory()) throw new Error('probe 需要具体文件，不是目录（目录请用 fs 子命令）');

  const head = readHead(abs, Math.min(st.size, SCAN_CAP));
  const buf = head.buf;
  const truncated = st.size > SCAN_CAP;
  const bin = parseBinary(abs);
  const sha = opts.noHash ? null : sha256File(abs);

  const { ascii, uni } = scanSigs(buf);
  const sectionNames = (bin.sections || []).map((s) => s.name).filter(Boolean);

  // 托管特征
  const hasBsjb = ascii.includes('BSJB');
  const hasMscoree = ascii.includes('mscoree.dll');
  const hasMscorlib = ascii.includes('mscorlib');
  const dotnetBy = [hasMscoree && 'mscoree.dll', hasMscorlib && 'mscorlib'].filter(Boolean);
  const dotnet = hasBsjb && dotnetBy.length > 0;
  const clrVer = ascii.includes('v4.0.30319') ? 'v4.0.30319 (.NET Framework 4.x)'
    : ascii.includes('v2.0.50727') ? 'v2.0.50727 (.NET Framework 2.0/3.5)'
      : hasBsjb ? '有元数据，版本未识别' : null;

  const hits = {};
  for (const [k, tokens] of Object.entries(SIGS)) hits[k] = hitTokens(ascii, uni, sectionNames, tokens);

  const ent = sectionEntropy(abs, bin);
  const entropyHigh = ent.some((s) => s.entropy > 7.2);
  const packedHits = [...hits.packed, ...(hits.packcn || [])];
  // 原节区搬空：虚拟大小有、文件里没数据 → 运行期才填，加密壳的典型布局
  const hollowSections = bin.format === 'PE' && bin.sections
    ? bin.sections.filter((s) => s.rawSize === 0 && s.vsize > 0) : [];
  const hollow = hollowSections.length > 0;

  const imports = bin.format === 'PE' ? peImports(buf, bin) : null;
  const dynNeeded = bin.format === 'ELF' ? bin.dynNeeded || [] : [];

  const textLike = (bin.format === 'unknown' || bin.format === 'empty')
    && (looksLikeText(buf) || isTextExt(abs));

  const overlay = overlayInfo(abs, bin, st.size);
  const containerKind = containerKindOf(buf, hits);

  const ctx = {
    format: bin.format, isPe: bin.format === 'PE', isElf: bin.format === 'ELF', isMachO: bin.format === 'Mach-O',
    dotnet, dotnetBy, clrVer, hits, sectionNames, entropyHigh, packedHits, imports, dynNeeded, textLike,
    containerKind, overlay, hollow, hollowSections,
    apk: bin.format === 'ZIP/OOXML' && ascii.includes('classes.dex'),
    jar: bin.format === 'ZIP/OOXML' && ascii.includes('META-INF/MANIFEST.MF'),
  };
  const verdict = classify(ctx);
  const packerFamily = (packedHits.length > 0 || entropyHigh || hollow)
    ? PACK_FAMILY[packerFamilyOf(ctx)] : null;

  const result = {
    file: abs, sha256: sha, size: st.size, format: bin.format, truncated,
    machine: bin.machine || null, bits: bin.bits || null,
    pe_magic: bin.peMagic || null,
    elf_type: bin.type || null,
    sections: sectionNames,
    section_entropy: ent,
    timestamp: bin.format === 'PE' ? describeStamp(bin.timestamp) : null,
    dotnet, clr_version: clrVer, packed_hits: packedHits, entropy_high: entropyHigh,
    packer_family: packerFamily, hollow_sections: hollowSections.length,
    container_kind: containerKind,
    overlay: { bytes: overlay.bytes, ratio: Number(overlay.ratio.toFixed(4)), section_bytes: overlay.sectionBytes, self_extract: overlay.selfExtract },
    imports: imports ? { dlls: imports.dlls.length, funcs: imports.funcCount, names: imports.dlls.slice(0, 12).map((d) => d.name) } : null,
    dyn_needed: dynNeeded,
    signatures: hits,
    route: verdict.route, stack: verdict.stack,
    logic_in_machine_code: verdict.logicInMachineCode,
    ghidra: verdict.ghidra, tool: verdict.tool,
    advice: verdict.advice,
  };

  if (!sha) {
    result.artifact = null; result.samplesDir = null; result.hash_skipped = true;
    return result;
  }
  const outDir = path.join(conf.samplesRoot, sha.slice(0, 12).toLowerCase());
  fs.mkdirSync(outDir, { recursive: true });
  const outFile = path.join(outDir, 'probe.json');
  fs.writeFileSync(outFile, JSON.stringify(result, null, 2), 'utf8');
  result.artifact = outFile;
  result.samplesDir = outDir;
  return result;
}

function describeStamp(unix) {
  if (!unix) return '0（已被清零，常见于可复现构建或刻意抹除）';
  const d = new Date(unix * 1000);
  const y = d.getFullYear();
  if (y > 2035 || y < 1990) return `${d.toISOString().replace('T', ' ').slice(0, 19)}（异常值，不可信）`;
  return d.toISOString().replace('T', ' ').slice(0, 19);
}

export function renderProbe(r) {
  const L = [];
  L.push(`=== 路由判定: ${r.file} ===`);
  L.push(`大小        : ${r.size.toLocaleString('en-US')} B   sha256: ${r.sha256 || '跳过（--no-hash）'}`);
  L.push(`格式        : ${r.format}${r.machine ? ' / ' + r.machine : ''}${r.bits ? ' / ' + r.bits + ' 位' : ''}${r.pe_magic ? ' / ' + r.pe_magic : ''}${r.elf_type ? ' / ' + r.elf_type : ''}`);
  if (r.sections.length) L.push(`节区        : ${r.sections.join(', ')}`);
  if (r.timestamp) L.push(`编译时间戳  : ${r.timestamp}`);
  if (r.section_entropy.length) L.push(`节区熵      : ${r.section_entropy.map((s) => s.name + '=' + s.entropy).join(' ')}`);
  if (r.format === 'PE') L.push(`CLR 元数据  : ${r.dotnet} ${r.clr_version || ''}`.trim());
  if (r.imports) L.push(`导入表      : ${r.imports.dlls} 个 DLL / ${r.imports.funcs} 个函数${r.imports.names.length ? ' —— ' + r.imports.names.join(', ') : ''}`);
  if (r.dyn_needed.length) L.push(`依赖库      : ${r.dyn_needed.length} 个 —— ${r.dyn_needed.slice(0, 12).join(', ')}`);
  L.push(`加壳迹象    : ${r.packed_hits.length ? r.packed_hits.join(',') : '无'}   高熵节=${r.entropy_high}`);
  if (r.packer_family || r.hollow_sections) {
    L.push(`壳族        : ${r.packer_family || '未识别'}${r.hollow_sections ? `   原节区搬空 ${r.hollow_sections} 节（文件里只有壳的数据）` : ''}`);
  }
  if (r.overlay && (r.overlay.bytes > 0 || r.container_kind.length)) {
    const mb = (n) => (n / 1048576).toFixed(1) + ' MB';
    if (r.overlay.bytes > 0) {
      L.push(`载荷 overlay: ${mb(r.overlay.bytes)} / 占文件 ${(r.overlay.ratio * 100).toFixed(2)}%（节区合计 ${mb(r.overlay.section_bytes)}）`);
    }
    L.push(`容器类型    : ${r.container_kind.length ? r.container_kind.join(' + ') : '未识别'}`);
  }
  if (r.truncated) L.push(`（文件超过 48 MB，特征只扫了前 48 MB）`);
  L.push('');
  L.push(`===> 技术栈: ${r.stack}`);
  L.push(`     逻辑在机器码里: ${r.logic_in_machine_code ? '是' : '否'}   反编译器: ${r.ghidra}`);
  L.push(`     推荐工具: ${r.tool}`);
  { const lbl = ROUTE_LABEL[r.route] || ""; L.push(lbl ? `     路由: ${r.route}（${lbl}）` : `     路由: ${r.route}`); }
  L.push('');
  for (const line of r.advice) L.push(line);
  L.push('');
  L.push(`已落盘: ${r.artifact}`);
  return L.join('\n');
}

export { magicOf };