// 技术栈判定表 —— 这个包唯一不可替代的东西
// 核心不是"哪门语言"，而是"逻辑到底在不在机器码里"：不在的，进反编译器就是翻译宿主
// 指纹一律用完整令牌：短子串实测误报（'eAPI' 命中 fileAPI、'rustc' 命中 trustcanon）

export const SIGS = {
  python: ['_MEIPASS', 'PYZ-00.pyz', 'PyInstaller', 'py2exe', 'libpython', 'Py_SetPythonHome',
    'python27.dll', 'python3.dll', 'python310.dll', 'python311.dll', 'python312.dll', 'python313.dll', '_pyi_'],
  nuitka: ['Nuitka', 'nuitka_onefile'],
  java: ['JNI_CreateJavaVM', 'jvm.dll', 'launch4j', 'jpackage', 'Java Virtual Machine', 'HotSpot Virtual Machine'],
  eyuyan: ['krnln.fnr', 'krnln.fne', 'krnln5', '.ecode', '本程序使用易语言编写', 'dywt.com.cn'],
  electron: ['app.asar', 'electron.asar', 'libcef.dll', 'nw.dll', 'CefSharp.Core.dll'],
  go: ['Go build ID:', 'runtime.main', '.gopclntab'],
  rust: ['panicked at', 'core::panicking', 'rust_begin_unwind', 'library/std/src'],
  swift: ['libswiftCore', 'swift_allocObject', 'SwiftNativeNSArrayBase', '__swift_FORCE_LOAD'],
  delphi: ['Borland', 'Embarcadero', 'TApplication', 'System.SysUtils'],
  ruby: ['!ruby/object', 'RubyGems', 'RbConfig', 'OCRA', 'x64-msvcrt-ruby', 'ruby32.dll'],
  dlang: ['_Dmain', 'druntime', 'core.demangle'],
  nodepkg: ['NODE_SEA_BLOB', 'NODE_SEA_FUSE', 'pkg/prelude/bootstrap.js', '__nexe', 'nexe.js'],
  nativeaot: ['System.Private.CoreLib', 'NativeAOT'],
  packed: ['UPX0', 'UPX1', 'UPX2', '.aspack', '.adata', 'ASPack', 'MPRESS1', 'MPRESS2',
    'themida', 'Themida', 'VMProtect', '.vmp0', '.vmp1'],
  // 国产加密 / 内存加载壳：名字不像 UPX/VMProtect 那样全球通用，但特征同样硬。
  // 实测样本 .qvmp 节区（QVM 系）与 MITU_BIN 资源（MiTu 系内存加载），upx -d 对这两类一律无效。
  packcn: ['.qvmp0', '.qvmp1', '.qvmp2', '.qvmp3', '.qvmp',
    'MITU_BIN', 'Mitu_Memory_Patch', 'MiTu_DrawPanel'],
  // 安装器/自解压：壳本身有意义，但答案在壳尾部的载荷里，对壳用 L2/L3 是白跑
  container: ['Inno Setup Setup Data (', 'Inno Setup Messages (', 'InnoSetupLdrWindow',
    'Nullsoft Install System', 'Nullsoft.NSIS', 'NSIS Error',
    '7zS.sfx', '7zSD.sfx', ';!@Install@!UTF-8!',
    'InstallShield', 'ISSetupStream', '.wixburn', 'wixburn:'],
};

const C = (s) => 'scripts/rea.mjs ' + s;

// 壳族判定 —— "先脱壳"这句话对压缩壳成立，对虚拟化 / 内存加载壳不成立。
// 实测：国产 QVMP 系（.qvmp 节区）与 MiTu 系（MITU_BIN + 进程镂空）都不是 upx -d 能解的，
// 而 .vmp 节名 + 原节区搬空，多是被二次打包的商业软件，不是原版 VMProtect 的 VM 节。
export const PACK_FAMILY = {
  upx: 'UPX 压缩壳',
  vmp: 'VMProtect / Themida 虚拟化壳',
  vmp_hollow: '二次打包 / 内存加载壳（.vmp 节名 + 原节区搬空）',
  qvmp: '国产 QVMP 系加密壳（.qvmp 节区）',
  mitu: 'MiTu 内存加载壳（MITU_BIN 资源 + 进程镂空）',
  unknown: '未识别壳',
};

export function packerFamilyOf(x) {
  const tok = (x.hits && x.hits.packcn) || [];
  const secs = (x.sectionNames || []).join(' ');
  const packed = x.packedHits || [];
  if (tok.some((t) => /MITU|Mitu|MiTu/.test(t)) || /MITU/i.test(secs)) return 'mitu';
  if (/\.qvmp/i.test(secs) || tok.some((t) => /^\.qvmp/.test(t))) return 'qvmp';
  if (packed.some((t) => /UPX/i.test(t))) return 'upx';
  if (/\.vmp/i.test(secs) && x.hollow) return 'vmp_hollow';
  if (packed.some((t) => /vmp|VMProtect|Themida|themida/i.test(t))) return 'vmp';
  return 'unknown';
}

// 表：自上而下，先认"逻辑不在机器码里"的，再认原生
export const RULES = [
  {
    // 容器排在最前：壳里有没有东西，比壳本身是什么语言更要紧
    id: 'container',
    when: (x) => x.containerKind.length > 0 || (x.isPe && x.overlay && x.overlay.selfExtract),
    stack: (x) => `安装器 / 自解压容器（${x.containerKind.length ? x.containerKind.join(' + ') : 'overlay 载荷'} 外壳）`,
    logic: false, ghidra: '不值得',
    tool: '拆包工具（见下）→ 对解出的真身重跑 probe',
    advice: (x) => {
      const ov = x.overlay || { bytes: 0, ratio: 0, sectionBytes: 0 };
      const mb = (n) => (n / 1048576).toFixed(1) + ' MB';
      const L = [
        '【不要对壳做 L2/L3】这是安装器 / 自解压外壳：机器码只是解压与安装逻辑，你要的答案在壳尾部的载荷里。',
      ];
      if (ov.bytes > 0) {
        L.push(`  载荷：overlay ${mb(ov.bytes)}，占文件 ${(ov.ratio * 100).toFixed(2)}%（节区合计仅 ${mb(ov.sectionBytes)}）`);
      } else {
        L.push('  载荷：整包即载荷（无 PE 节区概念，直接解容器）');
      }
      L.push(`  容器类型：${x.containerKind.length ? x.containerKind.join(' + ') : '未识别（仅 overlay 占比异常）'}`);
      const k = x.containerKind.join(' ');
      const steps = [];
      if (/Inno/.test(k)) {
        steps.push('innoextract --info "<样本>"            —— 版本、是否加密',
          'innoextract -l --list-sizes "<样本>"     —— 先看清单，别急全解',
          'innoextract -e -d <out> "<样本>"         —— 解包');
      }
      if (/NSIS/.test(k)) steps.push('7z x "<样本>" -o<out>             —— 7-Zip 直接开 NSIS',
        '再翻 $PLUGINSDIR 与脚本资源，别先看入口函数');
      if (/InstallShield/.test(k)) steps.push('"<样本>" /a /s /v"/qn TARGETDIR=<out>"   —— 响应式安装解包',
        '不支持 /a 时：装进干净沙箱，用 Process Monitor 记录落盘点');
      if (/Burn|Wix/.test(k)) steps.push('dark.exe -x <out> "<样本>"          —— WiX Toolset 拆 bundle');
      if (/7z/.test(k)) steps.push('7z x "<样本>" -o<out>             —— 7-Zip SFX 直接解');
      if (/RAR/.test(k)) steps.push('unrar x "<样本>" <out>           —— RAR SFX 直接解');
      if (/MSI/.test(k)) steps.push('msiexec /a "<样本>" /qb TARGETDIR=<out>   —— 管理安装解包（不写注册表）',
        '或 lessmsi x "<样本>" <out>');
      if (steps.length === 0) steps.push(`按 overlay 起点（${ov.sectionBytes} B 之后）裁出载荷，看头部是否 MZ / 7z / ZIP / Rar!，再对症解`);
      steps.forEach((s, i) => L.push(`  ${i + 1}) ${s}`));
      L.push('  再) 解出的目录跑 fs（文件头真类型 + 配置预览），.ini/.xml/.json 里通常已有"装了什么、连哪些地址"');
      L.push('  末) 只对载荷里真正的主体 exe 重跑 probe；Qt/VC 运行库这类依赖不必逐个分析');
      if (/Inno/.test(k)) L.push('  注：[Run]/[Registry]/[Code] 段压在 Setup 数据里，裸字符串读不到；要安装期行为只能运行时观察（沙箱 + Process Monitor），静态到这里为止。');
      L.push('  停手线：清单 + 配置 + 主体 exe 的 L0/L1 已能回答"是什么 / 怎么联网"，对壳开 L2/L3 是纯浪费。');
      return L;
    },
  },
  {
    id: 'dotnet',
    when: (x) => x.isPe && x.dotnet,
    stack: '.NET（C# / VB / F#）', logic: false, ghidra: '不值得',
    tool: 'REA 托管 provider（inspect_managed_*）',
    advice: (x) => [
      '【不要用反编译器】这是 .NET(CLI) 程序，逻辑在 IL 里，反编译器只能看到 CIL 解释器骨架。',
      `CLR 版本：${x.clrVer || '未识别'}   证据：BSJB + ${x.dotnetBy.join(' / ')}`,
      '按顺序走：',
      `  1) ${C('ask inspect_binary_hardening')} / ${C('ask inspect_pe_imports')}  —— 加壳、导入（秒级）`,
      `  2) ${C('ask inspect_managed_artifact')}                     —— PE/COR20/元数据规模/MVID`,
      `  3) ${C('types <样本>')}                                     —— 类型清单 + 命名空间（翻页取全）`,
      `  4) ${C('types <样本> --match "XXX.*" --batch 20')}          —— 定向取方法（绕 64MB 上限）`,
      `  5) ${C('strings <样本>')}                                   —— 字符串兜底（REA 的 user_strings 在 .NET 上常为 0）`,
    ],
  },
  {
    id: 'nuitka',
    when: (x) => x.hits.nuitka.length > 0,
    stack: 'Python（Nuitka 编译）', logic: true, ghidra: '值得',
    tool: 'REA 原生 provider（Ghidra 后端）',
    advice: (x) => [
      'Nuitka 把 Python 先转 C 再编译，**逻辑在机器码里**，可以走原生路径。',
      `  1) 命中 ${x.hits.nuitka.join(', ')}`,
      `  2) ${C('strings <样本>')} —— 模块名、配置常量、原 .py 路径常留着`,
      `  3) ${C('ask open_binary {"path":"<样本>"}')} → list_procedures → procedure_pseudo_code`,
    ],
  },
  {
    id: 'python_packaged',
    when: (x) => x.hits.python.length > 0,
    stack: 'Python 打包（PyInstaller / py2exe）', logic: false, ghidra: '不值得',
    tool: 'pyinstxtractor + pycdc / decompyle3',
    advice: (x) => [
      '【不要用反编译器】exe 里是 CPython 解释器 + 打包的 .pyc，反编译出来是解释器源码，不是业务逻辑。',
      `  1) 命中 ${x.hits.python.join(', ')}`,
      '  2) 解包：python pyinstxtractor.py <样本> → 得到 .pyc 与 PYZ',
      '  3) 反编译 .pyc：pycdc（3.x 新版）或 decompyle3 / uncompyle6（对应版本）',
      `  4) ${C('strings <样本>')} —— 打包产物常留原 .py 路径与配置`,
    ],
  },
  {
    id: 'java',
    when: (x) => x.hits.java.length > 0,
    stack: 'Java（launch4j / jpackage / JNI）', logic: false, ghidra: '不值得',
    tool: 'CFR / Procyon / JD-GUI',
    advice: (x) => [
      '【不要用反编译器】exe 只是 JVM 启动器，业务逻辑在 .class / .jar 里。',
      `  1) 命中 ${x.hits.java.join(', ')}`,
      '  2) 找同目录 jre\\ （或 lib/runtime）与 *.jar',
      '  3) jar 解压取 .class → CFR / Procyon / JD-GUI',
      '  4) jpackage 产物在 app\\ 下；launch4j 只是壳，真身在 jar',
    ],
  },
  {
    id: 'eyuyan',
    when: (x) => x.hits.eyuyan.length > 0,
    stack: (x) => {
      const fam = packerFamilyOf(x);
      return (x.packedHits.length > 0 || x.entropyHigh || x.hollow)
        ? `易语言 + ${PACK_FAMILY[fam]}` : '易语言';
    },
    logic: true,
    ghidra: (x) => ((x.packedHits.length > 0 || x.hollow) ? '脱壳后才有意义' : '仅辅助'),
    tool: (x) => ((x.packedHits.length > 0 || x.hollow)
      ? '先 pe 看结构 → 脱壳/动态 dump → 再回易语言路径'
      : '易语言专用反编译 + L1 字符串'),
    advice: (x) => {
      const packed = x.packedHits.length > 0 || x.entropyHigh || x.hollow;
      const fam = packerFamilyOf(x);
      if (packed) {
        return [
          '【易语言 + 加密壳：两件事要分开说】语言是易语言没错，但这层壳把代码与字符串一起锁了——中文文案在这一步扫不出来，不是漏扫，是加密。',
          `  1) 命中 ${x.hits.eyuyan.join(', ')}`,
          `  2) 壳族 ${PACK_FAMILY[fam]}${x.hollow ? '；原节区被搬空，文件里只有壳的数据，其余留给运行期' : ''}`,
          `  3) 先看结构：${C('pe <样本>')} —— 资源表 / 版本信息 / 导出名 / 内嵌 PE，这几样多半仍是明文`,
          `  4) 再扫串：${C('strings <样本>')} —— 能捞到没被加密的资源与壳自身的文案，业务中文通常拿不到`,
          `  5) 要业务逻辑只有两条路：脱壳（内存 dump + 修 IAT）或运行时 dump，之后对镜像重跑 probe`,
          '  停手线：结构 + 资源 + 配置 + 可执行体的 L0/L1 已能说清"是什么、装了什么"，不必为加密段硬啃壳的伪代码。',
        ];
      }
      return [
        '【易语言：编译成原生，但对反编译器不友好】满是指令间接触发与表驱动，伪代码可读性差、耗时长。',
        `  1) 命中 ${x.hits.eyuyan.join(', ')} —— krnln 是易语言运行库标记，版本资源里常有"本程序使用易语言编写"`,
        `  2) 优先 L1：${C('strings <样本>')}，窗体标题/按钮文案/常量表/接口地址全在里面（GBK 与 UTF-16 两条通道已自动开）`,
        '  3) 找同目录 *.fnr（支持库），库名直接暴露功能域',
        `  4) 要看资源与伪装手法用 ${C('pe <样本>')}；确需控制流再用专用反编译，Ghidra 只作最后手段`,
      ];
    },
  },
  {
    id: 'electron',
    when: (x) => x.hits.electron.length > 0,
    stack: 'Electron / CEF / Node', logic: false, ghidra: '不值得',
    tool: 'asar 解包（npx asar extract）+ JS 反混淆',
    advice: (x) => [
      '【不要用反编译器】看到的是 Chromium/V8/Node 本体，业务在 JS 里。',
      `  1) 命中 ${x.hits.electron.join(', ')}`,
      '  2) 找 resources\\app.asar → npx asar extract app.asar out',
      '  3) 读 main.js / package.json，再决定要不要反混淆',
      '  4) 若同时是 .NET 承载（CefSharp），以 .NET 路径为主，JS 走 asar',
    ],
  },
  {
    id: 'nodepkg',
    when: (x) => x.hits.nodepkg.length > 0,
    stack: 'Node 打包（SEA / pkg / nexe）', logic: false, ghidra: '不值得',
    tool: 'SEA 提取 / pkg 解包',
    advice: (x) => [
      '【不要用反编译器】Node 单文件打包，业务是内嵌的 JS bundle。',
      `  1) 命中 ${x.hits.nodepkg.join(', ')}`,
      '  2) SEA：从尾部找 NODE_SEA_BLOB，按 fuse 偏移抠出 blob（或用 postject 读回）',
      '  3) pkg：用 pkg-fetch 对应的解包脚本取 snapshot，再 npm i -g 反美化',
      `  4) ${C('strings <样本>')} —— bundle 里的接口地址、密钥常量直接可读`,
    ],
  },
  {
    id: 'go',
    when: (x) => x.hits.go.length > 0,
    stack: 'Go', logic: true, ghidra: '可选',
    tool: 'go tool nm / REA 原生 provider',
    advice: (x) => [
      '【Go：反编译器能跑但通常不划算】符号常保留，先榨符号与字符串。',
      `  1) 命中 ${x.hits.go.join(', ')}`,
      `  2) ${C('strings <样本>')} —— Go 二进制字符串极丰富，接口/表名/路径常直接可读`,
      '  3) go tool nm <样本> 看函数名（符号未剥离时）',
      '  4) 定不下控制流再走原生路径；全量分析很慢',
    ],
  },
  {
    id: 'rust',
    when: (x) => x.hits.rust.length > 0,
    stack: 'Rust', logic: true, ghidra: '值得',
    tool: 'REA 原生 provider（Ghidra 后端）',
    advice: (x) => [
      'Rust：原生路径，反编译器可用。',
      `  1) 命中 ${x.hits.rust.join(', ')}`,
      `  2) ${C('ask inspect_file_strings {"path":"<样本>"}')}（秒级）`,
      `  3) ${C('ask open_binary {"path":"<样本>"}')} → list_procedures → procedure_pseudo_code`,
      '  4) Rust 大量单态化，函数数会远多于源码函数数',
    ],
  },
  {
    id: 'swift',
    when: (x) => x.hits.swift.length > 0,
    stack: 'Swift', logic: true, ghidra: '可选',
    tool: 'REA 原生 provider + swift demangle',
    advice: (x) => [
      'Swift：原生路径，符号可 demangle。',
      `  1) 命中 ${x.hits.swift.join(', ')}`,
      `  2) swift demangle --simplified <符号> 先把名字还原`,
      `  3) ${C('strings <样本>')} 拿资源名、接口地址`,
    ],
  },
  {
    id: 'delphi',
    when: (x) => x.hits.delphi.length > 0,
    stack: 'Delphi / C++Builder', logic: true, ghidra: '仅辅助',
    tool: 'IDR（Interactive Delphi Reconstructor）+ L1 字符串',
    advice: (x) => [
      'Delphi/BCB：反编译器对虚方法表与 RTTI 处理差，可读性低。',
      `  1) 命中 ${x.hits.delphi.join(', ')}`,
      '  2) 优先 IDR：能还原窗体、事件绑定、类结构',
      `  3) ${C('strings <样本>')} 拿窗体标题、SQL、接口地址`,
      '  4) 只在需要看具体算法时用反编译器',
    ],
  },
  {
    id: 'ruby',
    when: (x) => x.hits.ruby.length > 0,
    stack: 'Ruby（含打包器）', logic: false, ghidra: '不值得',
    tool: 'OCRA / Enigma 解包后直接读 .rb',
    advice: (x) => [
      '【不要用反编译器】Ruby 打包产物内嵌解释器，业务是明文/半混淆的 .rb。',
      `  1) 命中 ${x.hits.ruby.join(', ')}`,
      '  2) 找内嵌归档（OCRA 的 7z、Enigma 的虚拟文件系统），解出 .rb',
      '  3) 读不出再考虑运行时 dump；反编译器无意义',
    ],
  },
  {
    id: 'dlang',
    when: (x) => x.hits.dlang.length > 0,
    stack: 'D 语言', logic: true, ghidra: '值得',
    tool: 'REA 原生 provider（Ghidra 后端）+ dmangle',
    advice: (x) => [
      'D 语言：原生路径，反编译器可用。',
      `  1) 命中 ${x.hits.dlang.join(', ')}`,
      '  2) 符号可读时先用 dmangle 还原 D 风格名字',
      `  3) ${C('ask open_binary {"path":"<样本>"}')} → list_procedures → procedure_pseudo_code`,
    ],
  },
  {
    id: 'dotnet_nativeaot',
    when: (x) => !x.dotnet && x.hits.nativeaot.includes('System.Private.CoreLib'),
    stack: '.NET NativeAOT（编译成原生）', logic: true, ghidra: '可选',
    tool: 'REA 原生 provider + 托管符号旁证',
    advice: (x) => [
      'NativeAOT：C# 被编译成真实机器码，逻辑在机器码里，但符号常保留。',
      `  1) 证据：${x.hits.nativeaot.join(', ')}（无 BSJB 元数据）`,
      `  2) 先 ${C('strings <样本>')} —— 类型名/方法名常以字符串形式残留`,
      `  3) 再 ${C('ask list_procedures {"detail":"summary"}')} 看函数总数`,
    ],
  },
  {
    id: 'wasm',
    when: (x) => x.format === 'WASM',
    stack: 'WebAssembly', logic: false, ghidra: '不值得',
    tool: 'wasm2wat / wasm-decompile',
    advice: () => [
      '【不是原生二进制】WebAssembly 模块，反编译器无意义。',
      '  1) wasm2wat 转文本，或 wasm-decompile 转类 C 伪码',
      `  2) ${C('strings <样本>')} 拿导入表里的宿主接口名`,
    ],
  },
  {
    id: 'archive',
    when: (x) => ['ZIP/OOXML', '7z', 'RAR'].includes(x.format) || x.apk || x.jar,
    stack: '归档容器（ZIP / 7z / RAR / APK / JAR）', logic: false, ghidra: '不值得',
    tool: '解包后按内容分别处理',
    advice: (x) => [
      '【不是二进制可执行体】这是归档容器，先解开再看。',
      x.apk ? '  识别为 APK（内含 classes.dex）→ 用 jadx 直接反编译 dex' : '',
      x.jar ? '  识别为 JAR（内含 MANIFEST.MF）→ 解压取 .class 走 CFR / Procyon' : '',
      `  1) ${C('fs <路径>')} 先看目录与文件头真实类型`,
      '  2) 解开后对其中真正的可执行体重跑 probe',
    ].filter(Boolean),
  },
  {
    id: 'script',
    when: (x) => x.textLike,
    stack: '脚本 / 文本 / 配置', logic: false, ghidra: '不值得',
    tool: '直接读取',
    advice: () => [
      '【不要送任何反编译器】这是文本，直接读。',
      '  1) 直接打开或 cat；编码不明时先看 BOM',
      `  2) ${C('fs <所在目录>')} 把同目录的旁路文件一并看掉`,
    ],
  },
  {
    id: 'packed',
    when: (x) => x.packedHits.length > 0 || x.entropyHigh,
    stack: (x) => `${x.format} 原生 + ${PACK_FAMILY[packerFamilyOf(x)]}`,
    logic: true, ghidra: '脱壳后才有意义',
    tool: (x) => {
      const fam = packerFamilyOf(x);
      if (fam === 'upx') return 'upx -d（压缩壳，可直接解）';
      if (fam === 'vmp') return 'x64dbg + Scylla / PE-sieve（虚拟化壳只能运行时 dump）';
      return '先 pe 拿结构，脱壳走运行时 dump（PE-sieve / x64dbg + Scylla）';
    },
    advice: (x) => {
      const fam = packerFamilyOf(x);
      const L = [
        '【加壳：先认壳族，再决定值不值】不同壳族能做的事完全不同，"统一 upx -d"是错的。',
        `  1) 命中 ${x.packedHits.join(', ') || '无签名但高熵'}   高熵节=${x.entropyHigh}${x.hollow ? '   原节区被搬空：文件里只有壳的数据' : ''}`,
        `  2) 壳族 ${PACK_FAMILY[fam]}`,
      ];
      if (fam === 'upx') {
        L.push('  3) 压缩壳：upx -d "<样本>" 直接解，解完对产物重跑 probe（最省时间的一条路）');
      } else if (fam === 'vmp') {
        L.push('  3) 虚拟化壳：静态脱不掉，别在伪代码上耗——跑起来 dump（PE-sieve 或 x64dbg + Scylla），或只做行为观察');
      } else if (fam === 'vmp_hollow') {
        L.push('  3) .vmp 节名 + 原节区搬空，多是被二次打包的商业软件，不是原版 VMProtect 的 VM 节：静态只能拿壳的加载器');
        L.push(`  4) 先 ${C('pe <样本>')}：资源表 / 版本信息 / 导出名 / 内嵌 PE 往往仍是明文，业务体叫什么都写在里面`);
      } else if (fam === 'qvmp') {
        L.push('  3) 国产 QVMP 系：upx -d 与通用脱壳机一律无效；业务体常常不在这个文件里');
        L.push(`  4) 先 ${C('pe <样本>')} 看资源与导出，再看同目录是否有隐藏属性/无扩展名的第二个可执行体`);
      } else if (fam === 'mitu') {
        L.push('  3) MiTu 系内存加载壳：载荷就在资源里（MITU_BIN），壳用进程镂空把 DLL 手动映射进内存');
        L.push(`  4) ${C('pe <样本>')} 会直接指出内嵌 PE 的大小；它常与同目录另一个文件字节相同，一比就有结论`);
      } else {
        L.push('  3) 壳族未识别：先 pe 看节区搬空与资源，再决定是脱壳还是只做行为观察');
      }
      L.push('  末) 脱壳（dump + 修 IAT）后必须重跑 probe：判定变了才谈得上反编译，没变就还是壳');
      return L;
    },
  },
  {
    id: 'native',
    when: () => true,
    stack: '原生 C/C++（或未识别编译产物）', logic: true, ghidra: '值得',
    tool: 'REA 原生 provider（Ghidra 后端）',
    advice: (x) => {
      const lines = [
        `${x.format} 原生二进制，走反编译路径：`,
        `  1) ${C('ask inspect_file_strings {"path":"<样本>"}')} —— 秒级，先看有什么`,
        `  2) ${C('ask open_binary {"path":"<样本>"}')} → list_procedures（首次几分钟，之后毫秒级）`,
        `  3) ${C('ask procedure_pseudo_code {"procedure":"0x..."}')} 看关键函数`,
      ];
      if (x.format === 'ELF') lines.push(`  ELF 附加：依赖库 ${x.dynNeeded.length} 个 → readelf -d 交叉核对`);
      const imp = x.imports;
      if (x.isPe && imp) {
        if (imp.dlls.length === 0 || imp.dlls.length <= 3) {
          lines.push(`  注：导入 DLL 仅 ${imp.dlls.length} 个、函数 ${imp.funcCount} 个 → 可能运行时解析（插件化/壳/打包器）`);
          lines.push(`      先用 ${C('strings <样本>')} 找线索，再决定是否值得全量反编译。`);
        } else {
          lines.push(`  导入表正常：${imp.dlls.length} 个 DLL / ${imp.funcCount} 个函数 → 普通编译产物，可直接进反编译。`);
        }
      }
      return lines;
    },
  },
];

const TEXT_EXT = new Set(['.py', '.js', '.mjs', '.cjs', '.ts', '.vbs', '.vbe', '.ps1', '.bat', '.cmd', '.sh',
  '.json', '.xml', '.ini', '.cfg', '.config', '.log', '.txt', '.md', '.csv', '.html', '.htm', '.css',
  '.java', '.cs', '.go', '.rs', '.rb', '.lua', '.php', '.sql', '.yml', '.yaml', '.toml']);

export function classify(x) {
  for (const r of RULES) {
    let hit = false;
    try { hit = r.when(x); } catch { hit = false; }
    if (!hit) continue;
    return {
      route: r.id,
      stack: typeof r.stack === 'function' ? r.stack(x) : r.stack,
      logicInMachineCode: typeof r.logic === 'function' ? r.logic(x) : r.logic,
      ghidra: typeof r.ghidra === 'function' ? r.ghidra(x) : r.ghidra,
      tool: typeof r.tool === 'function' ? r.tool(x) : r.tool,
      advice: r.advice(x),
    };
  }
  return null;
}

export function isTextExt(file) {
  const ext = (file.match(/\.[A-Za-z0-9]+$/) || [''])[0].toLowerCase();
  return TEXT_EXT.has(ext);
}

export function looksLikeText(buf) {
  if (!buf.length) return false;
  const n = Math.min(buf.length, 2048);
  let printable = 0;
  for (let i = 0; i < n; i++) {
    const b = buf[i];
    if ((b >= 32 && b < 127) || b === 9 || b === 10 || b === 13 || b >= 128) printable++;
  }
  return printable / n > 0.9;
}

// 路由代号的中文注释：只用于终端输出那一行，JSON 里的 route 保持英文代号不变。
export const ROUTE_LABEL = {
  container: "安装包/自解压容器",
  dotnet: ".NET 托管程序 / IL",
  dotnet_nativeaot: ".NET NativeAOT / 原生编译",
  nuitka: "Nuitka 打包的 Python",
  python_packaged: "Python 打包程序",
  java: "Java 程序",
  eyuyan: "易语言程序",
  electron: "Electron 应用",
  nodepkg: "Node 打包程序",
  go: "Go 程序",
  rust: "Rust 程序",
  swift: "Swift 程序",
  delphi: "Delphi / C++Builder 程序",
  ruby: "Ruby 打包程序",
  dlang: "D 语言程序",
  wasm: "WebAssembly",
  archive: "归档文件",
  script: "脚本",
  packed: "加壳程序，需先脱壳",
  native: "原生程序，逻辑在机器码里",
};