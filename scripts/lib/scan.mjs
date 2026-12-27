// L0 目录侦察 + L1 裸字符串扫描 —— 两层都不依赖 REA，纯 Node
import fs from 'node:fs';
import path from 'node:path';
import { magicOf, readHead } from './format.mjs';
import { sha256File } from './probe.mjs';

// ---------------- L0：目录与旁路文件 ----------------

const EXT_KIND = {
  '.config': '配置', '.cfg': '配置', '.ini': '配置', '.json': '配置', '.xml': '配置', '.conf': '配置',
  '.log': '日志', '.txt': '文本',
  '.db': '数据库', '.sqlite': '数据库', '.sqlite3': '数据库', '.mdb': '数据库', '.accdb': '数据库', '.fls': '数据库(伪装扩展名)',
  '.dll': '二进制', '.exe': '二进制', '.so': '二进制', '.dylib': '二进制', '.node': '二进制', '.dat': '资源',
  '.pak': '资源', '.bin': '资源', '.resx': '资源', '.resources': '资源',
};

function walk(root, maxDepth) {
  const out = [];
  const stack = [{ dir: root, depth: 0 }];
  while (stack.length) {
    const { dir, depth } = stack.pop();
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (depth < maxDepth) stack.push({ dir: full, depth: depth + 1 });
      } else if (e.isFile()) {
        let size = 0;
        try { size = fs.statSync(full).size; } catch { continue; }
        out.push({ full, rel: path.relative(root, full), name: e.name, size });
      }
    }
  }
  return out;
}

function isExecLike(f, platform = process.platform) {
  const ext = path.extname(f.name).toLowerCase();
  if (['.exe', '.dll', '.so', '.dylib', '.node'].includes(ext)) return true;
  if (platform !== 'win32' && !ext) {
    try { return (fs.statSync(f.full).mode & 0o111) !== 0; } catch { return false; }
  }
  return false;
}

// 主文件自动选取：优先"带同名 .config 的可执行体"，其次排除安装器类，再取最大
export function pickMainFile(root, files) {
  const execs = files.filter((f) => isExecLike(f));
  if (!execs.length) return null;
  const withCfg = execs.filter((f) => fs.existsSync(f.full + '.config'));
  if (withCfg.length) return withCfg.sort((a, b) => b.size - a.size)[0];
  const skip = /vc_?redist|chrome|setup|unins|update|安装|installer/i;
  const filtered = execs.filter((f) => !skip.test(f.name));
  return (filtered.length ? filtered : execs).sort((a, b) => b.size - a.size)[0];
}

// 文本预览：BOM/零字节判编码，纯 hex 导出自动解码（国产工具常见 hex 文本）
export function textPreview(file, max = 140) {
  let buf;
  try { ({ buf } = readHead(file, 4096)); } catch { return null; }
  if (!buf.length) return null;
  let printable = 0;
  for (const b of buf) if ((b >= 32 && b < 127) || b === 9 || b === 10 || b === 13 || b >= 128) printable++;
  if (printable / buf.length < 0.92) return null;

  let txt;
  if (buf.length > 1 && buf[0] === 0xff && buf[1] === 0xfe) txt = buf.subarray(2).toString('utf16le');
  else if (buf.length > 2 && buf[0] === 0xef && buf[1] === 0xbb) txt = buf.subarray(3).toString('utf8');
  else {
    let zeros = 0;
    for (let i = 1; i < Math.min(200, buf.length); i += 2) if (buf[i] === 0) zeros++;
    if (zeros > 30) txt = buf.toString('utf16le');
    else {
      // 无 BOM 的文本可能是 UTF-8 也可能是 GBK（国产软件/易语言）；UTF-8 解出替换符就换 GBK 试
      const u8 = buf.toString('utf8');
      if (u8.includes('\ufffd')) {
        try {
          const g = new TextDecoder('gbk').decode(buf);
          if (!g.includes('\ufffd')) txt = g;
          else txt = u8.split('\ufffd').length <= g.split('\ufffd').length ? u8 : g;
        } catch { txt = u8; }
      } else txt = u8;
    }
  }
  let one = txt.replace(/\s+/g, ' ').trim();

  const hexOnly = one.replace(/[^0-9A-Fa-f]/g, '');
  if (one.length > 80 && hexOnly.length > one.length * 0.8 && hexOnly.length % 2 === 0) {
    try {
      const hb = Buffer.from(hexOnly, 'hex');
      const asU16 = hb.toString('utf16le').replace(/\s+/g, ' ').trim();
      if (/[A-Za-z]{4,}/.test(asU16) && asU16.length > 20) one = '[HEX→UTF16] ' + asU16;
      else {
        const asU8 = hb.toString('utf8').replace(/\s+/g, ' ').trim();
        if (/[A-Za-z]{4,}/.test(asU8) && asU8.length > 20) one = '[HEX→UTF8] ' + asU8;
      }
    } catch { /* 解不出就保留原文 */ }
  }
  return one.length > max ? one.slice(0, max) + '…' : one;
}

export function sweepFs(target, conf, { maxDepth = 6, topN = 40 } = {}) {
  const abs = path.resolve(target);
  const st = fs.statSync(abs);
  const root = st.isDirectory() ? abs : path.dirname(abs);
  const files = walk(root, maxDepth);
  const main = st.isDirectory() ? pickMainFile(root, files) : { full: abs, rel: path.basename(abs), name: path.basename(abs), size: st.size };

  const rows = files.map((f) => {
    const ext = path.extname(f.name).toLowerCase();
    const kind = EXT_KIND[ext] || 'other';
    let magic = magicOf(f.full);
    const preview = (magic === 'unknown' || kind === '配置' || kind === '文本') ? textPreview(f.full) : null;
    if (preview) magic = 'TEXT';
    return { rel: f.rel, size: f.size, kind, magic, preview, full: f.full };
  });

  const totalBytes = files.reduce((s, f) => s + f.size, 0);
  const interesting = rows.filter((r) => r.kind !== 'other');

  let mainInfo = null;
  if (main) {
    const sha = sha256File(main.full);
    const { buf } = readHead(main.full, Math.min(main.size, 32 * 1024 * 1024));
    const ascii = buf.toString('latin1');
    mainInfo = {
      path: main.full, size: main.size, sha256: sha, magic: magicOf(main.full),
      dotnet: ascii.includes('BSJB') && (ascii.includes('mscorlib') || ascii.includes('mscoree')),
      go: ascii.includes('Go build ID:'),
      rust: ascii.includes('rustc'),
      delphi: ascii.includes('Borland') || ascii.includes('Embarcadero'),
    };
  }

  const dirName = mainInfo ? mainInfo.sha256.slice(0, 12).toLowerCase()
    : 'dir-' + root.replace(/[^A-Za-z0-9]+/g, '_').replace(/_+$/, '');
  const outDir = path.join(conf.samplesRoot, dirName);
  fs.mkdirSync(outDir, { recursive: true });
  const outFile = path.join(outDir, 'fs-sweep.json');
  fs.writeFileSync(outFile, JSON.stringify({
    root, main_file: mainInfo ? mainInfo.path : null, sha256: mainInfo ? mainInfo.sha256 : null,
    file_count: files.length, total_mb: Math.round(totalBytes / 1048576 * 100) / 100,
    files: rows.map(({ rel, size, kind, magic }) => ({ rel, size, kind, magic })),
  }, null, 2), 'utf8');

  return { root, files, rows, interesting, mainInfo, totalBytes, outFile, outDir, topN };
}

export function renderFs(r) {
  const L = [];
  L.push(`=== 目录: ${r.root} ===`);
  L.push(`文件数: ${r.files.length}   总大小: ${(r.totalBytes / 1048576).toFixed(2)} MB`);
  L.push('');
  L.push(`=== 体积 Top ${r.topN} ===`);
  for (const f of [...r.files].sort((a, b) => b.size - a.size).slice(0, r.topN)) {
    L.push(`${String(f.size).padStart(10)} B  ${f.rel}`);
  }
  L.push('');
  L.push('=== 旁路文件（按扩展名归类 + 文件头实测 + 文本预览）===');
  for (const row of r.interesting.sort((a, b) => a.rel.localeCompare(b.rel))) {
    L.push(`${row.kind.padEnd(10)} ${row.magic.padEnd(14)} ${String(row.size).padStart(9)} B  ${row.rel}`);
    if (row.preview) L.push('           ↳ ' + row.preview);
  }
  if (r.mainInfo) {
    L.push('');
    L.push('=== 主文件 ===');
    L.push(`路径: ${r.mainInfo.path}`);
    L.push(`大小: ${r.mainInfo.size} B`);
    L.push(`sha256: ${r.mainInfo.sha256}`);
    L.push(`magic: ${r.mainInfo.magic}`);
    L.push(`字节特征 .NET: ${r.mainInfo.dotnet}`);
    if (r.mainInfo.go) L.push('字节特征: Go 编译产物');
    if (r.mainInfo.rust) L.push('字节特征: 疑似 Rust 编译产物');
    if (r.mainInfo.delphi) L.push('字节特征: 疑似 Delphi/C++Builder');
  }
  L.push('');
  L.push(`已落盘: ${r.outFile}`);
  return L.join('\n');
}

// ---------------- L1：裸字符串 ----------------

const CATS = {
  端点URL: [/https?:\/\/[^\s"'<>]{4,120}/, /wss?:\/\/[^\s"'<>]{4,120}/],
  IP与端口: [/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d{2,5})?\b/],
  本机服务: [/127\.0\.0\.1/, /localhost(:\d+)?/],
  浏览器内核: [/CefSharp|libcef|chromium|Chromium|chrome\.exe|msedge|WebView2|Chrome_RenderWidget|remote-debugging|DevTools|user-data-dir/],
  自动化: [/ADB_INPUT_TEXT|\badb\b|SendInput|keybd_event|mouse_event|SetCursorPos|FindWindow|UIAutomation|PostMessage|selenium|chromedriver|WebDriver/],
  脚本注入: [/delete window\.|window\.chrome\s*=|executeScript|EvaluateScript|eval\(/],
  授权激活: [/activation|Activation|激活|授权|机器码|卡密|解绑|到期|试用|license|License|registr|serial|登录|注册/, /卡密|解绑|到期|试用/],
  凭证与令牌: [/token|Token|cookie|Cookie|password|Password|passwd|secret|apikey|api_key/],
  加密算法: [/AES|RSA|MD5|SHA1|SHA256|DES|Base64|HMAC|PBKDF2/],
  数据存储: [/SQLite|sqlite|OleDb|Access|\.mdb|\.accdb|\.fls|LocalDB/],
  硬编码路径: [/[A-Za-z]:\\\\?[A-Za-z0-9_\-\s\\]{3,120}\.(exe|dll|db|dat|ini|json|xml|log)/],
  平台特征: [/boss|Boss|BOSS|zhipin|zhilian|智联|51job|前程无忧|liepin|猎聘|58同城|yupao|鱼泡/],
};

const NOISE = /PublicKeyToken=|Culture=neutral|Version=\d+\.\d+\.\d+\.\d+|assemblyIdentity|mscorlib|System\.(Drawing|Windows\.Forms|Resources)|ResourceReader/;
const IP_LIKE = /^\d{1,3}(\.\d{1,3}){3}(:\d{2,5})?$/;
const IP_ANY = /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/;

// ---------------- 中文通道 ----------------
// 两条通道都要开：GBK（国产软件、易语言、Delphi 的常见编码）与 UTF-16（Windows 资源、清单）。
// 但"能解码"不等于"是字"——二进制随机字节能解出成片汉字，实测 24 MB 加密体 UTF-16 通道
// 直出 8.7 万条垃圾。所以加一道闸：命中常用字的比例够高才算字符串。
const COMMON_CJK = ('的一是在不了有和人这中大为上个国我以要他时来用们生到作地于出就分对成会可主发年动同工也能下过子说产种面而方后多定行学法所民得经十三之进着等部度家电力里如水化高自二理起小物现实加量都两体制机当使点从业本去把性好应开它合还因由其些然前外天政四日那社义事平形相全表间样与关各重新线内数正心反你明看原又么利比或但质气第向道命此变条只没结解问意建月公无系军很情者最立代想已通并提直题党程展五果料象员革位入常文总次品式活设及管特件长求老头基资边流路级少图山统接知较将组见计别她手角期根论运农指几九区强放决西被干做必战先回则任取据处队南给色光门即保治北造百规热领七海口东导器压志世金增争济阶油思术极交受联什认六共权收证改清己美再采转更单风切打白教速花带安场身车例真务具万每目至达走积示议声报斗完类八离华名确才科张信马节话米整空元况今集温传土许步群广石记需段研界拉林律叫且究观越织装影算低持音众书布复容儿须际商非验连断深难近矿千周委素技备半办青省列习响约支般史感劳便团往酸历市克何除消构府称太准精值号率族维划选标写存候毛亲快效斯院查江型眼王按格养易置派层片始却专状育厂京识适属圆包火住调满县局照参红细引听该铁价严龙飞')
  .split('').filter((c, i, a) => a.indexOf(c) === i);
const COMMON_SET = new Set(COMMON_CJK);

function cjkLike(s) {
  let cjk = 0;
  let common = 0;
  for (let i = 0; i < s.length; i++) {          // 索引循环比 for..of 快一倍
    const c = s.charCodeAt(i);
    if (c === 0xfffd) return false;              // 解码失败留下的替换符
    if (c >= 0x4e00 && c <= 0x9fa5) {
      cjk++;
      if (COMMON_SET.has(s[i])) common++;
    }
  }
  if (cjk < 2) return false;
  return common / cjk >= 0.4;
}

// GBK 通道：按"ASCII 可打印 + 合法 GBK 双字节"连续段切，避免跨字节错位解出假字
// 先按字节判"汉字区对"（前导 0xB0-0xF7、尾 0xA1-0xFE）够 2 对才解码：
// 24 MB 加密体上 1.33M 个候选段全解码要约 2 秒，加这道预筛后只剩零头
function gbkRuns(buf, minChars) {
  let dec;
  try { dec = new TextDecoder('gbk'); } catch { return []; }
  const out = [];
  let start = -1;
  let chars = 0;
  let han = 0;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b >= 0x20 && b <= 0x7e) {
      if (start < 0) { start = i; chars = 0; han = 0; }
      chars++;
      continue;
    }
    if (b >= 0x81 && b <= 0xfe && i + 1 < buf.length) {
      const t = buf[i + 1];
      if (t >= 0x40 && t <= 0xfe && t !== 0x7f) {
        if (start < 0) { start = i; chars = 0; han = 0; }
        chars++;
        if (b >= 0xb0 && b <= 0xf7 && t >= 0xa1) han++;
        i++;
        continue;
      }
    }
    if (start >= 0) {
      if (chars >= minChars && han >= 2) {
        try { out.push(dec.decode(buf.subarray(start, i))); } catch { /* 解不出就丢 */ }
      }
      start = -1;
    }
  }
  if (start >= 0 && chars >= minChars && han >= 2) {
    try { out.push(dec.decode(buf.subarray(start, buf.length))); } catch { /* 同上 */ }
  }
  return out;
}

// UTF-16 通道：先按可打印/汉字跑正则，再用 cjkLike 挡噪声
function utf16Runs(uni, minChars) {
  const out = [];
  const re = new RegExp(`[\\x20-\\x7E\\u3000-\\u303F\\u4e00-\\u9fa5\\uFF00-\\uFFEF]{${minChars},}`, 'g');
  for (const m of uni.matchAll(re)) if (cjkLike(m[0])) out.push(m[0]);
  return out;
}

// 挑"最像正常文本"的几条给人看：常用字占比高、长度适中、ASCII 段是词而非乱码
function sampleScore(s) {
  let common = 0;
  let cjk = 0;
  let ascii = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (c >= 0x4e00 && c <= 0x9fa5) { cjk++; if (COMMON_SET.has(ch)) common++; }
    else if (c >= 0x20 && c <= 0x7e) ascii++;
  }
  if (cjk < 2) return -1;
  const ratio = common / cjk;
  return ratio * 10 + Math.min(cjk + ascii * 0.3, 24) / 24 * 5;
}

function pickSample(list, n) {
  return [...new Set(list)]
    .map((s) => [s, sampleScore(s)])
    .filter(([, sc]) => sc > 0)
    .sort((a, b) => b[1] - a[1])
    .slice(0, n)
    .map(([s]) => s);
}

export function sweepStrings(file, conf, { minLen = 6, regex = '', context = 60, all = false, includeNoise = false } = {}) {
  const abs = path.resolve(file);
  const st = fs.statSync(abs);
  const cap = 256 * 1024 * 1024;
  const buf = st.size > cap ? readHead(abs, cap).buf : fs.readFileSync(abs);

  const ascii = buf.toString('latin1');
  const uni = buf.toString('utf16le');

  const asciiSet = new Set();
  const asciiRe = new RegExp(`[\\x20-\\x7E]{${minLen},}`, 'g');
  for (const m of ascii.matchAll(asciiRe)) asciiSet.add(m[0]);

  const gbk = gbkRuns(buf, 4).filter(cjkLike);
  const utf16 = utf16Runs(uni, 4);

  const set = new Set(asciiSet);
  const chinese = new Set([...gbk, ...utf16]);
  for (const s of chinese) set.add(s);

  const strings = [...set];
  const channels = { ascii: asciiSet.size, gbk: new Set(gbk).size, utf16: new Set(utf16).size };
  const result = {};
  for (const [cat, pats] of Object.entries(CATS)) {
    const hits = new Set();
    for (const s of strings) {
      if (!includeNoise && NOISE.test(s)) continue;
      if (cat === 'IP与端口') {
        if (IP_LIKE.test(s)) {
          if (!s.includes(':') && /\.0$/.test(s)) continue;      // 1.0.0.0 / 17.4.0.0 是版本号
          hits.add(s); continue;
        }
        if (!IP_ANY.test(s)) continue;
        const ip = (s.match(/\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?/) || [''])[0];
        if (!ip) continue;
        if (!ip.includes(':') && /\.0$/.test(ip)) continue;
        hits.add(ip); continue;
      }
      if (cat === '端点URL') {
        for (const p of pats) {
          const m = s.match(p);
          if (m) { hits.add(m[0].replace(/["'<>].*$/, '')); break; }
        }
        continue;
      }
      if (pats.some((p) => p.test(s))) { hits.add(s); break; }
    }
    if (hits.size) result[cat] = [...hits];
  }

  if (regex) {
    const re = new RegExp(regex, 'g');
    const out = new Set();
    for (const blob of [ascii, uni]) {
      for (const m of blob.matchAll(re)) {
        const start = Math.max(0, m.index - context);
        const seg = blob.slice(start, start + context * 2 + m[0].length);
        out.add(seg.replace(/[^\x20-\x7E\u4e00-\u9fa5]/g, ' ').trim());
      }
    }
    if (out.size) result['自定义'] = [...out].sort();
  }

  const sha = sha256File(abs);
  const outDir = path.join(conf.samplesRoot, sha.slice(0, 12).toLowerCase());
  fs.mkdirSync(outDir, { recursive: true });
  const outFile = path.join(outDir, 'strings-sweep.json');
  fs.writeFileSync(outFile, JSON.stringify({
    file: abs, sha256: sha, size: st.size, min_len: minLen,
    channels,
    total_strings: strings.length, categories: result,
    cjk_sample: { gbk: pickSample(gbk, 40), utf16: pickSample(utf16, 40) },
    all_strings: all ? strings : null,
    all_strings_hint: all ? undefined : '全量串未写入（体积大）；需要时加 --all 重跑',
  }, null, 2), 'utf8');

  return {
    file: abs, size: st.size, total: strings.length, result, channels, outFile, sha, all,
    cjkSample: { gbk: pickSample(gbk, 12), utf16: pickSample(utf16, 6) },
  };
}

export function renderStrings(r, ms) {
  const L = [];
  L.push(`=== 扫描: ${r.file} ===`);
  L.push(`大小: ${r.size.toLocaleString('en-US')} B   提取串: ${r.total}   耗时: ${(ms / 1000).toFixed(1)} 秒`);
  if (r.channels) L.push(`通道: ASCII ${r.channels.ascii} / GBK ${r.channels.gbk} / UTF-16 中文 ${r.channels.utf16}（中文两条通道都按常用字比例过了噪声闸）`);
  for (const [cat, list] of Object.entries(r.result)) {
    L.push('');
    L.push(`--- ${cat} (${list.length}) ---`);
    for (const s of list.slice(0, 30)) L.push('  ' + s.trim());
    if (list.length > 30) L.push(`  ... 另有 ${list.length - 30} 条，见落盘文件`);
  }
  // 中文串：不分类也要让人看见，否则"扫到没扫到"无从判断
  const cs = r.cjkSample || { gbk: [], utf16: [] };
  if ((cs.gbk.length || cs.utf16.length)) {
    L.push('');
    L.push('--- 中文串样本（GBK / UTF-16 通道，未过滤） ---');
    for (const s of cs.gbk.slice(0, 12)) L.push('  [GBK] ' + s.replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 90));
    for (const s of cs.utf16.slice(0, 6)) L.push('  [U16] ' + s.replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 90));
    L.push('  （加密体上的中文串多为错位假字；能读出成句中文才说明这一段没被加密）');
  }
  L.push('');
  if (!r.all) L.push('（全量串未落盘；需要时加 --all）');
  L.push(`已落盘: ${r.outFile}`);
  return L.join('\n');
}
