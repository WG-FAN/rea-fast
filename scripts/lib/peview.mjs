// L1.5：PE 结构取证 —— 节区 / 资源 / 版本信息 / 清单 / 导出 / 导入
// 加密壳样本上，这一层比反编译有用得多：壳把代码锁住了，但资源表、版本信息、
// 导出名、节区搬空布局往往还是明文的，业务体叫什么叫、藏了几个载荷全在这里。
// 纯 Node，零依赖；非 PE 目标只报真实类型，让上层改走 probe / strings。
import fs from 'node:fs';
import path from 'node:path';
import { parsePe, parseBinary, entropyOf, magicOf } from './format.mjs';
import { sha256File } from './probe.mjs';

const RES_TYPE = {
  1: 'CURSOR', 2: 'BITMAP', 3: 'ICON', 4: 'MENU', 5: 'DIALOG', 6: 'STRING', 7: 'FONTDIR', 8: 'FONT',
  9: 'ACCELERATOR', 10: 'RCDATA', 11: 'MESSAGETABLE', 12: 'GROUP_CURSOR', 14: 'GROUP_ICON',
  16: 'VERSION', 17: 'DLGINCLUDE', 19: 'PLUGPLAY', 20: 'VXD', 21: 'ANICURSOR', 22: 'ANIICON',
  23: 'HTML', 24: 'MANIFEST',
};

function rva2off(pe, rva) {
  for (const s of pe.sections) {
    const span = Math.max(s.vsize, s.rawSize);
    if (rva >= s.vaddr && rva < s.vaddr + span) return s.rawPtr + (rva - s.vaddr);
  }
  return rva < 0x1000 ? rva : -1;
}

// ---------- 资源树 ----------
function readResources(buf, pe) {
  const dir = pe.dirs[2];
  if (!dir || !dir.rva) return [];
  const base = rva2off(pe, dir.rva);
  if (base < 0) return [];
  const out = [];
  const walk = (off, level, trail) => {
    if (off < 0 || off + 16 > buf.length || level > 3) return;
    const n = buf.readUInt16LE(off + 12) + buf.readUInt16LE(off + 14);
    for (let i = 0; i < n; i++) {
      const e = off + 16 + i * 8;
      if (e + 8 > buf.length) return;
      const nameRaw = buf.readUInt32LE(e);
      const target = buf.readUInt32LE(e + 4);
      const isName = (nameRaw & 0x80000000) !== 0;
      // level 0 才是"资源类型"，往下都是资源 ID / 语言 ID，别重复套类型名
      let name;
      if (isName) {
        const so = base + (nameRaw & 0x7fffffff);
        if (so + 2 > buf.length) continue;
        const len = buf.readUInt16LE(so);
        name = buf.toString('utf16le', so + 2, Math.min(so + 2 + len * 2, buf.length));
      } else {
        const id = nameRaw & 0x7fffffff;
        name = (level === 0 && RES_TYPE[id]) ? `${RES_TYPE[id]}/${id}` : String(id);
      }
      const isDir = (target & 0x80000000) !== 0;
      const to = base + (target & 0x7fffffff);
      if (isDir) walk(to, level + 1, trail.concat(name));
      else {
        const rva = buf.readUInt32LE(to);
        const size = buf.readUInt32LE(to + 4);
        out.push({ path: trail.concat(name).join('/'), type: trail[0] || '', size, rva, off: rva2off(pe, rva) });
      }
    }
  };
  walk(base, 0, []);
  return out;
}

// ---------- VS_VERSIONINFO ----------
function readVersionInfo(buf, res) {
  if (!res || res.off < 0 || res.off + res.size > buf.length) return null;
  const end = res.off + res.size;
  const align4 = (o) => (o + 3) & ~3;
  const readBlock = (off) => {
    if (off + 6 > end) return null;
    const wLength = buf.readUInt16LE(off);
    const wValueLength = buf.readUInt16LE(off + 2);
    const wType = buf.readUInt16LE(off + 4);
    let p = off + 6;
    let key = '';
    while (p + 1 < off + wLength && p < end) {
      const c = buf.readUInt16LE(p);
      p += 2;
      if (c === 0) break;
      key += String.fromCharCode(c);
    }
    const blockEnd = off + wLength;
    p = align4(p);
    const valueBytes = wType === 1 ? wValueLength * 2 : wValueLength;
    const valueOff = p;
    const childStart = align4(valueOff + valueBytes);
    const children = [];
    let q = childStart;
    while (q < blockEnd) {
      const c = readBlock(q);
      if (!c || !c.wLength) break;
      children.push(c);
      q = align4(q + c.wLength);
    }
    return { key, wLength, wType, valueOff, valueBytes, children };
  };
  const root = readBlock(res.off);
  if (!root) return null;
  const kv = {};
  const pair = (n) => {
    if (n.wType !== 1 || !(n.valueBytes > 0)) return;
    if (/^Translation$/i.test(n.key)) return; // 二进制语言码，解码只会出乱码
    const raw = buf.toString('utf16le', n.valueOff, n.valueOff + n.valueBytes);
    const v = raw.replace(/\0+$/, '');
    if (/[\u0000-\u0008\u000e-\u001f\ufffd]/.test(v)) return;
    kv[n.key] = v;
  };
  const collect = (node) => {
    for (const c of node.children) {
      if (/^[0-9A-Fa-f]{8}$/.test(c.key)) { for (const p of c.children) pair(p); } // 080404B0 字符串表
      else if (c.children.length) collect(c);
      else pair(c);
    }
  };
  collect(root);
  // VS_FIXEDFILEINFO：产物版本号（dwFileVersionMS/LS）
  let fixedVersion = null;
  if (!root.children.length && root.valueBytes >= 52 && buf.readUInt32LE(root.valueOff) === 0xFEEF04BD) {
    const ms = buf.readUInt32LE(root.valueOff + 8);
    const ls = buf.readUInt32LE(root.valueOff + 12);
    fixedVersion = [ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff].join('.');
  }
  return { kv, fixedVersion };
}

// ---------- 导出 ----------
function readExports(buf, pe) {
  const dir = pe.dirs[0];
  if (!dir || !dir.rva) return null;
  const eo = rva2off(pe, dir.rva);
  if (eo < 0 || eo + 40 > buf.length) return null;
  const nameRva = buf.readUInt32LE(eo + 12);
  const no = rva2off(pe, nameRva);
  const printable = (s) => s.length > 0 && /^[\x20-\x7e]{1,96}$/.test(s);
  // 导出名是原始字节，中文名多为 GBK：ASCII 直出，其余按 GBK 解，解不出就丢
  const decName = (off) => {
    if (!(off > 0) || off >= buf.length) return '';
    const end = Math.min(off + 120, buf.length);
    const raw = buf.subarray(off, end);
    const nul = raw.indexOf(0);
    const bytes = nul >= 0 ? raw.subarray(0, nul) : raw;
    if (bytes.length === 0) return '';
    const latin = bytes.toString('latin1');
    if (/^[\x20-\x7e]+$/.test(latin)) return latin;
    try {
      const gbk = new TextDecoder('gbk').decode(bytes);
      if (gbk && !/\ufffd/.test(gbk) && !/[\u0000-\u001f]/.test(gbk)) return gbk;
    } catch { /* 解不出就当没有 */ }
    return '';
  };
  const dll = decName(no);
  const count = buf.readUInt32LE(eo + 20);
  const nNames = buf.readUInt32LE(eo + 24);
  const namesRva = buf.readUInt32LE(eo + 32);
  const names = [];
  const nOff = rva2off(pe, namesRva);
  if (nOff > 0) {
    for (let i = 0; i < Math.min(nNames, 400); i++) {
      const p = nOff + i * 4;
      if (p + 4 > buf.length) break;
      const so = rva2off(pe, buf.readUInt32LE(p));
      const nm = decName(so);
      if (printable(nm) || /[\u4e00-\u9fff]/.test(nm)) names.push(nm);
    }
  }
  return { dllName: dll, count, names };
}

function readManifest(buf, res) {
  if (!res || res.off < 0 || res.off + res.size > buf.length) return null;
  const txt = buf.toString('utf8', res.off, res.off + res.size);
  return {
    execLevel: (txt.match(/requestedExecutionLevel[^>]*level="([^"]+)"/) || [])[1] || null,
    identity: (txt.match(/assemblyIdentity[^>]*name="([^"]+)"/) || [])[1] || null,
    dpiAware: /dpiAware/.test(txt),
    uiAccess: (txt.match(/uiAccess="([^"]+)"/) || [])[1] || null,
    raw: txt,
  };
}

export function peView(file, conf) {
  const abs = path.resolve(file);
  const st = fs.statSync(abs);
  if (st.isDirectory()) throw new Error('pe 需要具体文件，不是目录（目录请用 fs 子命令）');
  const sha = sha256File(abs);
  const whole = st.size <= 512 * 1024 * 1024 ? fs.readFileSync(abs) : null;
  const pe = whole ? parsePe(whole, st.size) : null;
  if (!pe) {
    const bin = parseBinary(abs);
    return { file: abs, sha256: sha, size: st.size, notPe: true, format: bin.format || magicOf(abs) };
  }
  const buf = whole;

  const sections = pe.sections.map((s) => {
    const has = s.rawSize > 0 && s.rawPtr + s.rawSize <= buf.length;
    const data = has ? buf.subarray(s.rawPtr, s.rawPtr + s.rawSize) : null;
    return {
      name: s.name, vsize: s.vsize, rawSize: s.rawSize, rawPtr: s.rawPtr,
      entropy: data ? entropyOf(data) : null,
      hollow: s.rawSize === 0 && s.vsize > 0,   // 虚拟占位、文件里没数据：运行期才填，典型加壳
    };
  });
  const hollow = sections.filter((s) => s.hollow);

  const resources = readResources(buf, pe).map((r) => {
    let hint = null;
    if (r.off > 0 && r.size >= 64 && r.off + r.size <= buf.length) {
      const head = buf.subarray(r.off, r.off + 2);
      if (head[0] === 0x4d && head[1] === 0x5a) {
        const sub = parsePe(buf.subarray(r.off, r.off + Math.min(r.size, 1 << 20)), r.size);
        hint = sub
          ? `内嵌 PE（${sub.peMagic} / ${sub.machine} / ${sub.nSections} 节 / 节区 ${sub.sections.map((x) => x.name).join(',')}）`
          : '内嵌 PE（头部不完整，可能是加密后的载荷）';
      } else if (r.type.startsWith('VERSION') || r.type.startsWith('MANIFEST') || /\.xml$/i.test(r.path)) {
        hint = '文本资源';
      }
    }
    return { ...r, hint };
  });

  const versionRes = resources.find((r) => r.type.startsWith('VERSION/'));
  const manifestRes = resources.find((r) => r.type.startsWith('MANIFEST/'));
  const exports = readExports(buf, pe);
  const imports = parseBinary(abs).format === 'PE' ? null : null; // 导入表由 probe 报，这里不重复算

  const secDir = pe.dirs[4];
  const out = {
    file: abs, sha256: sha, size: st.size, format: pe.peMagic, machine: pe.machine,
    timestamp: pe.timestamp, entryRva: `0x${pe.entryRva.toString(16)}`, imageBase: `0x${pe.imageBase.toString(16)}`,
    signed: !!(secDir && secDir.size > 0 && secDir.rva),
    sections, hollow_bytes: hollow.reduce((n, s) => n + s.vsize, 0),
    resources, version: versionRes ? readVersionInfo(buf, versionRes) : null,
    manifest: manifestRes ? readManifest(buf, manifestRes) : null,
    exports, imports,
  };

  const outDir = path.join(conf.samplesRoot, sha.slice(0, 12).toLowerCase());
  fs.mkdirSync(outDir, { recursive: true });
  out.file_json = path.join(outDir, 'pe-view.json');
  fs.writeFileSync(out.file_json, JSON.stringify({ ...out, manifest: out.manifest && { ...out.manifest, raw: undefined } }, null, 2), 'utf8');
  return out;
}

const mb = (n) => (n / 1048576).toFixed(2) + ' MB';

export function renderPeView(r) {
  if (r.notPe) {
    return [`=== 不是 PE: ${r.file} ===`, `实测格式: ${r.format}`, `按格式改走：node rea.mjs probe "${r.file}"`].join('\n');
  }
  const L = [];
  L.push(`=== PE 结构: ${r.file} ===`);
  L.push(`大小        : ${r.size.toLocaleString('en-US')} B   sha256: ${r.sha256}`);
  L.push(`格式        : ${r.format} / ${r.machine}   入口 ${r.entryRva}   ImageBase ${r.imageBase}`);
  if (r.timestamp) L.push(`编译时间戳  : ${new Date(r.timestamp * 1000).toISOString().replace('T', ' ').slice(0, 19)}`);
  L.push(`数字签名    : ${r.signed ? '有（安全目录非空）' : '无'}`);

  L.push('');
  L.push('=== 节区 ===');
  L.push('  名字            虚拟大小     文件大小     熵     备注');
  for (const s of r.sections) {
    const note = s.hollow ? '搬空（文件里无数据，运行期填充）' : '';
    L.push(`  ${s.name.padEnd(14)} ${String(s.vsize).padStart(10)} ${String(s.rawSize).padStart(11)} ${String(s.entropy ?? '-').padStart(6)}  ${note}`);
  }
  if (r.hollow_bytes > 0) {
    L.push(`  搬空合计: ${r.hollow_bytes.toLocaleString('en-US')} B（${mb(r.hollow_bytes)}）虚拟空间没有对应数据 → 加密壳布局，静态看不到这些节的内容`);
  }

  L.push('');
  L.push(`=== 资源 (${r.resources.length}) ===`);
  for (const x of r.resources.slice(0, 40)) {
    L.push(`  ${x.path.padEnd(22)} ${String(x.size).padStart(9)} B  ${x.hint || ''}`);
  }
  if (r.resources.length > 40) L.push(`  ... 另有 ${r.resources.length - 40} 条`);

  if (r.version) {
    L.push('');
    L.push('=== 版本信息 ===');
    for (const [k, v] of Object.entries(r.version.kv)) L.push(`  ${k.padEnd(18)} ${v}`);
    if (r.version.fixedVersion) L.push(`  ${'FixedFileVersion'.padEnd(18)} ${r.version.fixedVersion}`);
  }

  if (r.manifest) {
    L.push('');
    L.push('=== 清单 ===');
    if (r.manifest.identity) L.push(`  assemblyIdentity   ${r.manifest.identity}`);
    if (r.manifest.execLevel) L.push(`  执行级别           ${r.manifest.execLevel}`);
    if (r.manifest.dpiAware) L.push('  dpiAware           有');
  }

  if (r.exports) {
    L.push('');
    L.push(`=== 导出 (${r.exports.count}) ===`);
    const odd = !r.exports.dllName && r.exports.names.length === 0 && r.exports.count > 0;
    if (odd) {
      L.push('  导出表指向非可读数据：目录自相矛盾（多是加密壳破坏了导出目录或只留占位）');
      L.push('  → 别在这张表上耗，改用资源 / 版本信息 / 同目录文件定位业务体');
    } else {
      L.push(`  导出 DLL 名: ${r.exports.dllName || '(空)'}`);
      for (const n of r.exports.names.slice(0, 40)) L.push('  ' + n);
      if (r.exports.names.length > 40) L.push(`  ... 另有 ${r.exports.names.length - 40} 条`);
    }
  }

  L.push('');
  L.push('=== 交叉核对提示 ===');
  const names = r.sections.map((s) => s.name).join(' ');
  if (/\.qvmp|MITU/i.test(names) || r.resources.some((x) => /MITU/i.test(x.path))) {
    L.push('  国产加密/内存加载壳特征（.qvmp 节区 / MITU 资源）：先用资源表与导出名找业务体，别急着反编译壳');
  }
  if (r.exports && /\.exe$/i.test(r.exports.dllName) && /\.dll$/i.test(path.basename(r.file))) {
    L.push(`  导出 DLL 名是 exe（${r.exports.dllName}）而文件是 dll → 该 DLL 由 exe 改名/被壳改写，导出名泄露了原始产物名`);
  }
  if (r.exports && !r.exports.dllName && r.exports.names.length === 0 && r.exports.count > 0) {
    L.push('  导出目录不可信：别指望从这张表推断能力，先看资源与同目录文件');
  }
  const embedded = r.resources.filter((x) => x.hint && x.hint.startsWith('内嵌 PE'));
  if (embedded.length) {
    L.push(`  资源里有 ${embedded.length} 个内嵌 PE：${embedded.map((x) => `${x.path}(${x.size} B)`).join(', ')}`);
    L.push('  → 与同目录文件比大小/哈希，通常能直接对上（例如隐藏属性的同名 DLL）');
  }
  if (r.hollow_bytes > 0) L.push('  → 节区搬空 + 高熵：静态只能拿结构，代码内容必须脱壳或运行时 dump');
  L.push('');
  L.push(`已落盘: ${r.file_json}`);
  return L.join('\n');
}
