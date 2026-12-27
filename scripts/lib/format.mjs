// 二进制格式解析：PE / ELF / Mach-O 头与节表，外加通用魔数识别
// 只用 Buffer 与标准库，两个平台同一套判据
import fs from 'node:fs';

export function readHead(file, n = 4096) {
  const fd = fs.openSync(file, 'r');
  try {
    const size = fs.fstatSync(fd).size;
    const buf = Buffer.alloc(Math.min(n, size));
    fs.readSync(fd, buf, 0, buf.length, 0);
    return { buf, size };
  } finally { fs.closeSync(fd); }
}

export function magicOf(file) {
  let buf;
  try { ({ buf } = readHead(file, 16)); } catch { return 'unreadable'; }
  if (buf.length < 4) return 'empty';
  const hex = buf.subarray(0, Math.min(buf.length, 8)).toString('hex');
  const ascii = buf.toString('latin1');
  if (ascii.startsWith('SQLite format 3')) return 'SQLite';
  if (hex.startsWith('504b0304') || hex.startsWith('504b0506')) return 'ZIP/OOXML';
  if (hex.startsWith('52617221')) return 'RAR';
  if (hex.startsWith('377abcaf')) return '7z';
  if (hex.startsWith('4d5a')) return 'PE';
  if (hex.startsWith('7f454c46')) return 'ELF';
  if (hex.startsWith('cefaedfe') || hex.startsWith('cffaedfe') || hex.startsWith('feedface') || hex.startsWith('feedfacf')) return 'Mach-O';
  if (hex.startsWith('0061736d')) return 'WASM';
  if (hex.startsWith('1f8b')) return 'gzip';
  if (hex.startsWith('89504e47')) return 'PNG';
  if (hex.startsWith('ffd8ff')) return 'JPEG';
  if (hex.startsWith('25504446')) return 'PDF';
  if (hex.startsWith('cafebabe')) return 'Java class / Mach-O fat';
  return 'unknown';
}

export function entropyOf(buf) {
  if (!buf.length) return 0;
  const freq = new Int32Array(256);
  for (const b of buf) freq[b]++;
  let e = 0;
  for (const f of freq) if (f > 0) { const p = f / buf.length; e -= p * Math.log2(p); }
  return Math.round(e * 100) / 100;
}

function u16(buf, o) { return o + 2 <= buf.length ? buf.readUInt16LE(o) : 0; }
function u32(buf, o) { return o + 4 <= buf.length ? buf.readUInt32LE(o) : 0; }
function u64(buf, o) { return o + 8 <= buf.length ? Number(buf.readBigUInt64LE(o)) : 0; }

const MACHINE = { 0x014c: 'x86 (32 位)', 0x8664: 'x64 (64 位)', 0xaa64: 'ARM64', 0x01c4: 'ARM (Thumb-2)' };

// ---------------- PE ----------------
export function parsePe(buf, size) {
  if (buf.length < 0x40 || buf[0] !== 0x4d || buf[1] !== 0x5a) return null;
  const peOff = u32(buf, 0x3c);
  if (peOff + 24 > buf.length || buf[peOff] !== 0x50 || buf[peOff + 1] !== 0x45) return null;

  const machineRaw = u16(buf, peOff + 4);
  const nSections = u16(buf, peOff + 6);
  const stamp = u32(buf, peOff + 8);
  const optSize = u16(buf, peOff + 20);
  const optOff = peOff + 24;
  const magic = u16(buf, optOff);
  const peMagic = magic === 0x10b ? 'PE32' : magic === 0x20b ? 'PE32+' : '?';

  const dirOff = magic === 0x20b ? optOff + 112 : optOff + 96;
  const dirs = [];
  for (let i = 0; i < 16; i++) dirs.push({ rva: u32(buf, dirOff + i * 8), size: u32(buf, dirOff + i * 8 + 4) });

  const secOff = optOff + optSize;
  const sections = [];
  for (let i = 0; i < nSections; i++) {
    const o = secOff + i * 40;
    if (o + 40 > buf.length) break;
    sections.push({
      name: buf.toString('latin1', o, o + 8).replace(/\0+$/, ''),
      vsize: u32(buf, o + 8),
      vaddr: u32(buf, o + 12),
      rawSize: u32(buf, o + 16),
      rawPtr: u32(buf, o + 20),
    });
  }

  return {
    kind: 'pe', machineRaw, machine: MACHINE[machineRaw] || `0x${machineRaw.toString(16)}`,
    peMagic, nSections, sections, timestamp: stamp, dirs,
    entryRva: u32(buf, optOff + 16),
    imageBase: magic === 0x20b ? u64(buf, optOff + 24) : u32(buf, optOff + 28),
  };
}

// RVA → 文件偏移
function rvaToOff(pe, rva) {
  for (const s of pe.sections) {
    if (rva >= s.vaddr && rva < s.vaddr + Math.max(s.vsize, s.rawSize)) return s.rawPtr + (rva - s.vaddr);
  }
  return rva < 0x1000 ? rva : -1;
}

// 导入表：DLL 数与函数数（判断"是不是普通编译产物"的关键证据）
export function peImports(buf, pe) {
  const dir = pe.dirs[1];
  if (!dir || !dir.rva) return { dlls: [], funcCount: 0, note: '无导入表' };
  let off = rvaToOff(pe, dir.rva);
  if (off < 0) return { dlls: [], funcCount: 0, note: '导入目录不可定位' };
  const dlls = [];
  let funcCount = 0;
  for (let i = 0; i < 512 && off + 20 <= buf.length; i++, off += 20) {
    const nameRva = u32(buf, off + 12);
    const firstThunk = u32(buf, off + 16);
    const oft = u32(buf, off + 0);
    if (!nameRva && !firstThunk && !oft) break;
    const no = rvaToOff(pe, nameRva);
    const name = no >= 0 && no < buf.length ? buf.toString('latin1', no, Math.min(no + 128, buf.length)).split('\0')[0] : '';
    // 计函数数：走 OriginalFirstThunk（INT），没有就退 FirstThunk
    let fCount = 0;
    const thunkRva = oft || firstThunk;
    const to = rvaToOff(pe, thunkRva);
    if (to >= 0) {
      const wide = pe.peMagic === 'PE32+';
      const step = wide ? 8 : 4;
      for (let k = 0; k < 4096; k++) {
        const p = to + k * step;
        if (p + step > buf.length) break;
        const v = wide ? u64(buf, p) : u32(buf, p);
        if (!v) break;
        fCount++;
      }
    }
    funcCount += fCount;
    dlls.push({ name, funcs: fCount });
    if (dlls.length >= 128) break;
  }
  return { dlls, funcCount };
}

// ---------------- ELF ----------------
const E_MACHINE = { 3: 'x86', 8: 'MIPS', 20: 'PowerPC', 21: 'PowerPC64', 40: 'ARM', 62: 'x86-64', 183: 'aarch64', 243: 'RISC-V' };
const E_TYPE = { 1: 'ET_REL（目标文件）', 2: 'ET_EXEC（可执行）', 3: 'ET_DYN（PIE/共享库）', 4: 'ET_CORE（核心转储）' };

export function parseElf(buf, size) {
  if (buf.length < 52 || buf.readUInt32BE(0) !== 0x7f454c46) return null;
  const is64 = buf[4] === 2;
  const le = buf[5] !== 2;
  if (!le) return { kind: 'elf', bits: is64 ? 64 : 32, endian: 'big', sections: [], dynNeeded: [], note: '大端 ELF，仅识别到头部' };

  const r16 = (o) => (o + 2 <= buf.length ? buf.readUInt16LE(o) : 0);
  const r32 = (o) => (o + 4 <= buf.length ? buf.readUInt32LE(o) : 0);
  const r64 = (o) => (o + 8 <= buf.length ? Number(buf.readBigUInt64LE(o)) : 0);

  const type = r16(16);
  const machineRaw = r16(18);
  const entry = is64 ? r64(0x18) : r32(0x18);
  const phoff = is64 ? r64(0x20) : r32(0x1c);
  const shoff = is64 ? r64(0x28) : r32(0x20);
  const phentsize = r16(is64 ? 0x36 : 0x2a);
  const phnum = r16(is64 ? 0x38 : 0x2c);
  const shentsize = r16(is64 ? 0x3a : 0x2e);
  const shnum = r16(is64 ? 0x3c : 0x30);
  const shstrndx = r16(is64 ? 0x3e : 0x32);

  const sections = [];
  if (shoff && shnum && shentsize) {
    const nameTabOff = (() => {
      const o = shoff + shstrndx * shentsize;
      return o + shentsize <= buf.length ? (is64 ? r64(o + 24) : r32(o + 16)) : 0;
    })();
    for (let i = 0; i < Math.min(shnum, 96); i++) {
      const o = shoff + i * shentsize;
      if (o + shentsize > buf.length) break;
      const nameOff = r32(o);
      const name = nameTabOff && nameTabOff + nameOff < buf.length
        ? buf.toString('latin1', nameTabOff + nameOff, Math.min(nameTabOff + nameOff + 64, buf.length)).split('\0')[0]
        : '';
      sections.push({
        name,
        type: r32(o + 4),
        addr: is64 ? r64(o + 16) : r32(o + 12),
        offset: is64 ? r64(o + 24) : r32(o + 16),
        size: is64 ? r64(o + 32) : r32(o + 20),
      });
    }
  }

  // 动态段：DT_NEEDED 依赖库列表
  const dynNeeded = [];
  if (phoff && phnum) {
    let dyn = null, strtabAddr = 0, strtabSize = 0;
    const loads = [];
    for (let i = 0; i < Math.min(phnum, 64); i++) {
      const o = phoff + i * phentsize;
      if (o + phentsize > buf.length) break;
      const ptype = r32(o);
      const pOffset = is64 ? r64(o + 8) : r32(o + 4);
      const pVaddr = is64 ? r64(o + 16) : r32(o + 8);
      const pFilesz = is64 ? r64(o + 32) : r32(o + 16);
      if (ptype === 1) loads.push({ pOffset, pVaddr, pFilesz });       // PT_LOAD
      if (ptype === 2) dyn = { pOffset, pFilesz };                      // PT_DYNAMIC
    }
    if (dyn) {
      const entries = [];
      for (let o = dyn.pOffset; o + 16 <= Math.min(dyn.pOffset + dyn.pFilesz, buf.length); o += 16) {
        const tag = is64 ? r64(o) : r32(o);
        const val = is64 ? r64(o + 8) : r32(o + 4);
        if (tag === 0) break;
        entries.push([tag, val]);
      }
      for (const [tag, val] of entries) if (tag === 5) strtabAddr = val;
      for (const [tag, val] of entries) if (tag === 10) strtabSize = val;
      const map = (vaddr) => {
        for (const l of loads) if (vaddr >= l.pVaddr && vaddr < l.pVaddr + l.pFilesz) return l.pOffset + (vaddr - l.pVaddr);
        return -1;
      };
      const so = strtabAddr ? map(strtabAddr) : -1;
      if (so >= 0) {
        for (const [tag, val] of entries) {
          if (tag !== 1) continue;
          const p = so + val;
          if (p < buf.length) {
            const name = buf.toString('latin1', p, Math.min(p + 96, buf.length)).split('\0')[0];
            if (name) dynNeeded.push(name);
          }
        }
      }
    }
  }

  return {
    kind: 'elf', bits: is64 ? 64 : 32, endian: 'little',
    type: E_TYPE[type] || `type ${type}`,
    machineRaw, machine: E_MACHINE[machineRaw] || `0x${machineRaw.toString(16)}`,
    entry, sections, dynNeeded, nSections: shnum,
  };
}

// ---------------- Mach-O ----------------
const CPU = { 7: 'x86', 0x01000007: 'x86-64', 12: 'ARM', 0x0100000c: 'ARM64' };

export function parseMacho(buf, size) {
  if (buf.length < 28) return null;
  const magicLE = buf.readUInt32LE(0);
  if (magicLE !== 0xfeedface && magicLE !== 0xfeedfacf) return null;
  const is64 = magicLE === 0xfeedfacf;
  const cputype = buf.readUInt32LE(4);
  const ncmds = buf.readUInt32LE(16);
  const sizeOfCmds = buf.readUInt32LE(20);
  const sections = [];
  let off = is64 ? 32 : 28;
  const end = Math.min(off + sizeOfCmds, buf.length);
  for (let i = 0; i < ncmds && off + 8 <= end; i++) {
    const cmd = buf.readUInt32LE(off);
    const cmdsize = buf.readUInt32LE(off + 4);
    if (cmdsize < 8) break;
    if (cmd === 0x19 || cmd === 0x1) {           // LC_SEGMENT_64 / LC_SEGMENT
      const nsects = buf.readUInt32LE(off + (is64 ? 64 : 48));
      let so = off + (is64 ? 72 : 56);
      const secSize = is64 ? 80 : 68;
      for (let k = 0; k < nsects && so + secSize <= end; k++, so += secSize) {
        const name = buf.toString('latin1', so, so + 16).split('\0')[0];
        if (name) sections.push(name);
      }
    }
    off += cmdsize;
  }
  return { kind: 'macho', bits: is64 ? 64 : 32, cpu: CPU[cputype] || `cpu 0x${cputype.toString(16)}`, sections, ncmds };
}

export function parseBinary(file) {
  const { buf, size } = readHead(file, 1 << 20);   // 头 1 MB 足够解析表结构
  const pe = parsePe(buf, size);
  if (pe) return { format: 'PE', size, ...pe };
  const elf = parseElf(buf, size);
  if (elf) return { format: 'ELF', size, ...elf };
  const macho = parseMacho(buf, size);
  if (macho) return { format: 'Mach-O', size, ...macho };
  return { format: magicOf(file), size };
}
