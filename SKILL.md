---
name: rea-fast
description: reverse-engineer-anything 极速版（rea-fast）：基于 REA（reverse-engineer-anything）之上做提速处理——5.2 MB .NET 样本约 24 秒出技术栈、540 个类型、15,137 条字符串与端点，同目标第二次查询 Windows 330.9 秒→0.14 秒、Linux 38.4 秒→26 毫秒，跨 Windows/Linux/macOS 通用。用于解释功能、比较版本、反编译代码或指导重建、分析某个软件是什么、怎么工作、怎么联网、怎么授权、用了什么界面技术。
---

# REA 极速版 · 快速取证

> **闸门：先读这段，再往下翻。** 任何未知的 exe / dll / msi / 安装包 / 无扩展名二进制，第一条命令必须是下面这条，拿到 `route` 才允许决定下一步。没跑就说"这是原生程序""这是 Delphi""直接开反编译器"，算违规。
>
> 为什么写这么硬：实际发生过——分析一个 81 MB 的安装包时一上手就手写 PE 解析，绕过了这道判定，把壳当主体走了一遍。命令只写在文档中间当"建议"，就不会被执行。

```bash
node "<本技能>/scripts/rea.mjs" probe "样本.exe"
```
只要判定、不落盘时加 `--no-hash`：跳过整文件 sha256、不写 `probe.json`，判定与 advice 完全一致。实测 81.6 MB 安装包 3.4 秒 → 2.7 秒（此前 6.5 秒：主要开销是令牌扫描，v2.2.1 已改成单遍正则，不再随令牌数线性放大）。

| `route` | 拿到之后立刻做 | 明确不要做 |
|---|---|---|
| `container`（安装包/自解压容器） | 拆包：`innoextract --info` → `-l --list-sizes` → `-e -d`；MSI 用 `msiexec /a`，NSIS/7zSFX 用 `7z x`，Burn 用 `dark.exe`；再对载荷跑 `fs` / `strings` | ❌ 不要对壳 `open_binary`、不要 L2/L3（壳里只有解压逻辑）；`[Run]`/`[Registry]`/`[Code]` 静态读不到，别写成"未发现" |
| `dotnet`（.NET 托管程序 / IL） | 走托管路径（§4）：`types` 出类型清单、命名空间、程序集引用 | ❌ 不要 Ghidra |
| `native`（原生程序） | 先 §2 `fs` + §3 `strings`，结论不够再 §5 上原生 provider | ❌ 不要一上手全量反编译 |
| `delphi`（Delphi 程序） | §3 `strings` + IDR | ⚠️ 反编译器仅辅助 |
| `eyuyan`（易语言程序） | §2.5 `pe` 看结构 + §3 `strings`（中文走 GBK 通道）；**带壳时按 §1.2 分层说** | ❌ 易语言的间接调用在反编译器里几乎不可读，别硬啃伪代码 |
| `packed`（加壳程序） | 先看 `probe` 给的**壳族**，按 §1.2 分流：UPX 直接 `upx -d`；VMP/QVMP/MiTU 先 `pe` 拿明文结构，再决定是否运行时 dump | ❌ 脱壳前进去看到的还是壳；❌ 别把 `upx -d` 套到所有壳上 |
| 非 PE（脚本/归档/文档） | 直接读 + `fs` 判真实类型 | ❌ 不要当 exe 处理 |

括号里是给人看的中文注释；probe.json 里的 oute 仍是英文代号，写脚本、检索日志时用英文那一半。

判定给出：平台格式（PE/ELF/Mach-O）、架构、节区、编译时间戳、是否 .NET、加壳迹象、节区熵、导入表或依赖库，最后输出 `route` 与下一步命令。产物落 `<samplesRoot>/<sha12>/probe.json`（sha 小写）。

时间戳不可信时显式标注：`0`（已被清零）或年份 >2035（异常值），实测出现过 `2104-10-10`，那是可复现构建或刻意抹除，**不能当编译日期用**；Delphi 壳上常见的 `1992-06-19 22:22:17`（0x2A425E19）是编译器固定值，同样不是编译日期。

**能力分级（缺 REA 不等于不能用）**：`probe` 与 `types` 在常驻会话不可用时**只打降级告警、退出码 0**，不中断流程：

| 环境状态 | 可用能力 | 输出 |
|---|---|---|
| 只有 Node | L0 目录侦察 + L1 字符串裸扫 + 技术栈判定 | 硬编码端点、旁路文件真实类型、配置解码、平台特征——多数结论已够 |
| + REA 常驻 | 再加 L2 类型清单 / 命名空间 / 方法名 | `types-all.json`、`members-summary.json` |
| + REA + Ghidra/JDK 25 | 再加 L2' 原生反编译 | 伪代码、函数交叉引用 |

告警里会直接告诉用户"恢复 L2 跑 install"，所以**不要把 REA 缺失做成前置门槛**——先出 L0/L1 结论，再决定要不要补装。

## 这个技能解决什么

它不提供新的分析引擎，只决定**先看什么、什么时候停、什么结论算够**。引擎是 REA，流程在这里。

一个 5 MB 的 .NET 商业软件，真正定案的证据来自四层中的三层，反编译器一次都没用上：

| 层 | 手段 | 这次答了什么 | 成本 |
|---|---|---|---|
| L0 文件系统 | 目录树、`.config`/`.cfg`/`.log`、数据库文件头 | 五个平台配置、SQLite 库、部署结构 | 秒级 |
| L1 裸字符串 | ASCII + UTF-16 双扫 | 硬编码 `chrome.exe` 路径、`127.0.0.1/tap`、ADB 通道、反检测 JS | 秒级 |
| L2 元数据 | REA 托管 / 原生 provider | 540 个类型、命名空间分布、25 条程序集引用 | 10 秒 ~ 几分钟 |
| L3 代码逻辑 | IL / 伪代码 | 本次不需要 | 分钟起 |

**铁律：先判技术栈，再选路径。** 顺序走错，代价是几小时。

## 跨平台

一份 Node 代码，Windows / Linux / macOS 同一套，零第三方依赖。宿主平台的差异（服务注册、路径、格式判据）由 `scripts/lib/config.mjs` 与 `lib/mcp.mjs` 自动探测，**不存在"改配置"这一步**。

| 差异点 | Windows | Linux | macOS |
|---|---|---|---|
| 常驻服务注册 | 计划任务 `REA_Serve` | `systemd --user` 单元；无 systemd 时独立进程 + pidfile | 独立进程 + pidfile |
| 二进制容器 | PE | ELF（含 DT_NEEDED 依赖库） | Mach-O |
| checkpoint 缓存 | 无效（上游限定 Linux/macOS） | 可开（`checkpointDir`） | 可开 |

## 安装（agent 自动执行，不要问用户）

```bash
node "<本技能>/scripts/rea.mjs" doctor            # 一条命令报告能力等级，一行 JSON，退出码即状态
node "<本技能>/scripts/rea.mjs" install           # 注册常驻 + 拉起会话（首次约 20~60 秒）
```

路径全部自动探测（node 按 REA 版本门槛择优、rea CLI 定位、Ghidra/JDK 扫描、产物目录建在「文档/rea-samples」），探测结果写回 `scripts/config.json`。

**体检结果如实告诉使用者，不代装上游。** 本技能是 REA（reverse-engineer-anything）之上的流程层，REA 由使用者自己装——代装就等于替代，边界会乱。缺什么就直接说缺、缺了损失哪层：

| 缺什么 | 损失 | 要说的话 |
|---|---|---|
| 未装 REA（`rea-agents`） | L2/L3 不可用 | 「未检测到 REA 的运行时组件 `rea-agents`：.NET 样本拿不到类型清单、命名空间、程序集引用，只能靠字符串推断」 |
| 未装 Node / 版本低于门槛 | REA 跑不起来 | 门槛：22.x ≥22.23.4、24.x ≥24.22.1、26.12.1+ |
| 未装 Ghidra / JDK 25+ | 只影响原生样本 | 「原生样本只能靠字符串，看不到伪代码」。JDK 21 会 `provider_unavailable`，必须 25+ |

**只有使用者明确要求装依赖时才执行**（必须带 `--yes`，等价于他亲手点"确定"）：

```bash
node "<本技能>/scripts/rea.mjs" install --deps --yes              # 补 node + rea-agents
node "<本技能>/scripts/rea.mjs" install --deps --yes --with-ghidra # 再补 JDK 25 + Ghidra
```

**退出码比中文可靠，按它决策**：

| 退出码 | `level` | 含义 | 你该做什么 |
|---|---|---|---|
| 0 | `full` / `l2` | 全能力或仅差原生 | 直接分析 |
| 3 | `l0l1-only` | 只有 L0/L1 | **照常分析**，别阻塞；收尾注明 L2 未启用 |
| 4 | — | 需要确认，未做任何改动 | 把 `missing` 清单报给使用者，等他点头再带 `--yes` 重跑 |
| 1 | — | 硬失败 | 停下，报日志尾部（`doctor` 的 `hint` 会指出路径） |

依赖归属要分清：**Ghidra / JDK 是 REA 的依赖，不是本技能的**，只影响原生样本；Node 两边共用；L0/L1 零依赖。


## 1. 技术栈判定表

判定由 `probe` 自动给出（输出 `stack` / `logic_in_machine_code` / `tool` / `route`），下表是它的判据。**核心不是"哪门语言"，而是"逻辑到底在不在机器码里"**——不在的，进反编译器就是翻译宿主。

| 特征 | 结论 | 逻辑在哪 | 该用什么工具 | 反编译器 |
|---|---|---|---|---|
| `BSJB` + `mscoree`/`mscorlib` | .NET（C#/VB/F#） | IL | REA 托管 provider（`inspect_managed_*`） | ❌ 只看到 CLR |
| 导入表只有 `mscoree.dll` | 纯 .NET 壳 | IL | 同上 | ❌ |
| `Nuitka` | Python 先转 C 再编译 | 机器码 | REA 原生 provider | ✅ |
| `_MEIPASS`/`PYZ-00.pyz`/`libpython`/`py2exe` | Python 打包 | `.pyc` | pyinstxtractor → pycdc / decompyle3 | ❌ 只看到 CPython |
| `JNI_CreateJavaVM`/`jvm.dll`/`launch4j`/`jpackage` | Java | bytecode | CFR / Procyon / JD-GUI | ❌ 只看到 JVM |
| `app.asar`/`libcef.dll`/`nw.dll`/`CefSharp.Core.dll` | Electron / CEF / Node | JS | `npx asar extract` + 反混淆 | ❌ 只看到 V8 |
| `NODE_SEA_BLOB`/`pkg/prelude`/`__nexe` | Node 打包（SEA/pkg/nexe） | 内嵌 JS bundle | SEA 提取 / pkg 解包 | ❌ |
| `krnln.fnr`/`krnln.fne`/节区 `.ecode`/`本程序使用易语言编写`/`dywt.com.cn` | 易语言 | 机器码（间接调用密集） | 易语言专用反编译 + L1 字符串 | ⚠️ 仅辅助 |
| `Go build ID:`/`.gopclntab` | Go | 机器码（符号常保留） | `go tool nm` + strings → REA | ⚠️ 可选，很慢 |
| `panicked at`/`rust_begin_unwind`/`library/std/src` | Rust | 机器码 | REA 原生 provider | ✅ |
| `libswiftCore`/`swift_allocObject` | Swift | 机器码 | REA 原生 + `swift demangle` | ✅ |
| `Borland`/`Embarcadero`/`TApplication` | Delphi / C++Builder | 机器码（虚表密集） | IDR + L1 字符串 | ⚠️ 仅辅助 |
| `!ruby/object`/`RbConfig`/`x64-msvcrt-ruby` | Ruby（含 OCRA/Enigma 打包） | `.rb` | 解包后直接读 | ❌ |
| `_Dmain`/`druntime`/`core.demangle` | D 语言 | 机器码 | REA 原生 + `dmangle` | ✅ |
| `System.Private.CoreLib` 且无 `BSJB` | .NET NativeAOT | 机器码（符号常留） | strings + REA 原生 | ⚠️ 可选 |
| `\0asm` 魔数 | WebAssembly | 字节码 | wasm2wat / wasm-decompile | ❌ |
| ZIP/7z/RAR，含 `classes.dex`/`MANIFEST.MF` | APK / JAR | dex / bytecode | jadx / CFR | ❌ |
| `UPX0`/`UPX1`/`.vmp0`/`.vmp1`/`.qvmp*`/`Themida`/`MITU_BIN` 或高熵节（>7.2）或原节区搬空 | 加壳（**先认壳族**，见 §1.2） | 加密 | 按壳族分流（upx -d / 运行时 dump / 先 `pe` 看结构） | ⚠️ 脱壳后才有意义 |
| 非二进制（`.py`/`.js`/`.bat`/`.asar`/`.db`） | 脚本 / 归档 / 文档 | 明文 | 直接读 + `fs` 判真实类型 | ❌ |
| `Inno Setup Setup Data (`/`Nullsoft.NSIS`/`7zS.sfx`/`ISSetupStream`/`.wixburn`、OLE 头 `D0CF11E0`、或 overlay >4 MB 且占文件 >50% | 安装器 / 自解压容器 | 壳尾载荷 | 拆包（innoextract / `7z x` / `msiexec /a` / `dark.exe`） | ❌ 只看到解压逻辑 |
| 其余 PE/ELF/Mach-O，导入表正常 | 原生 C/C++ | 机器码 | REA 原生 provider（Ghidra 后端） | ✅ |

**兜底怎么判（一条都认不出来时）**：看导入表 / 依赖库。

- 导入正常（几十到几百个函数，PE）或依赖库正常（`libc` 之外还有一串，ELF）→ 普通编译产物，**交给反编译器**
- 导入极小（只有 `LoadLibrary` + `GetProcAddress`）或为空 → 代码可能在运行时才解析（插件化/壳/打包器），**先 `strings` 找线索再决定**，别直接开全量反编译

一句话记住：**反编译器只认真实指令流。逻辑不在机器码里的，进去就是几小时换一堆宿主源码。**

### 1.1 容器型样本（安装包）——先问"壳里有没有东西"

`probe` 判出 `route=container` 时，后面所有层都要换题目：**你要的答案不在壳的机器码里，在壳尾部塞进去的载荷里。**

| 事实 | 后果 |
|---|---|
| overlay 占文件 99%+，节区只有几十 KB | 对壳开 `open_binary` 是给解压逻辑建函数表，业务全在载荷 |
| Delphi 写的 Inno 壳还带 `TApplication`/`Borland` | 会先命中 Delphi 规则，所以容器判定必须排在它前面（已内置） |
| 壳的 PE 时间戳常是 `1992-06-19 22:22:17`（0x2A425E19） | Delphi 编译器的固定值，**不是编译日期**，别写进报告 |

拆完再分层，顺序不变：`fs`（文件头真类型 + 配置预览）→ `strings`（端点、默认口令、版本号）→ 只对载荷里真正的主体 exe 重跑 `probe`。

**静态到此为止的一条边界**：Inno 的 `[Run]`/`[Registry]`/`[Code]` 段压在 Setup 数据里，裸字符串读不到；需要"安装时到底执行了什么"只能运行时观察（干净沙箱 + Process Monitor），这是本技能不覆盖的一段，别把它写成"没发现"。装载器与运行库（Qt、VC runtime、文件图标库）也不必逐个分析。

**停手线**：安装清单 + 配置文件 + 主体 exe 的 L0/L1 已能回答"是什么、装了什么、连哪些地址"，此时收尾是对的，不是偷懒。

**指纹必须够"硬"**：实测短子串误报严重——`eAPI` 命中了 `node.exe` 里的 `fileAPI`，`rustc` 命中了 ICU 词典里的 `trustcanon`。所以全部用完整令牌，新增指纹时照此办理。

### 1.2 加壳型样本——先认壳族，别把 `upx -d` 当万能

`probe` 判出加壳时会一并给出**壳族**（输出里的"壳族"行）。不同壳族能做的事完全不同：

| 壳族 | 判据 | 静态能否取到业务体 | 该做什么 |
|---|---|---|---|
| `UPX 压缩壳` | `UPX0`/`UPX1` 节名 | 能 | `upx -d` 直接解，解完重跑 `probe` |
| `VMProtect 虚拟化壳` | `.vmp0`/`.vmp1` + 高熵 | 不能 | 跑起来 dump（PE-sieve / x64dbg + Scylla），别在伪代码上耗 |
| `.vmp 节名但原节区被搬空` | `.vmp*` 且 `.text/.rdata/.data` 文件大小 0 | 不能 | 多为二次打包的商业壳；先 `pe` 拿资源 / 版本信息 / 导出名 |
| `国产 QVMP 系加密壳` | `.qvmp*` 节区 | 不能 | `upx -d` 与通用脱壳机一律无效；业务体常在**同目录另一个文件**里 |
| `MiTu 系内存加载壳` | `MITU_BIN` 资源 + `Mitu_Memory_Patch` | 载荷就在资源里 | `pe` 会指出内嵌 PE 大小；与同目录隐藏属性文件比哈希常有结论 |
| 未识别 | 只有高熵，没有节名特征 | 未知 | 先 `pe` 看布局，再决定脱壳还是只做行为观察 |

三条硬规矩：

- **原节区搬空 = 文件里只有壳的数据**。`pe` 会把"虚拟大小有、文件大小 0"的节区标成"搬空（运行期填充）"并给出合计字节数；这个数字比熵更能一眼定性。
- **先结构后脱壳**：资源表、`VS_VERSIONINFO`、清单执行级别、导出（含 GBK 中文导出名）、内嵌 PE——这几样在加密壳下**常常仍是明文**，往往一句话就说清了"这是什么、装了什么"。
- **易语言 + 加密壳要分开说**：语言判定成立不代表字符串能扫出来。壳把代码与字符串一起锁了，中文文案扫不到是加密，不是漏扫——这条必须写进结论，否则用户会以为工具坏了。

**停手线**：结构 + 资源 + 版本信息 + 配置 + 同目录可执行体已能说清"是什么、怎么装、连什么"，就不必为加密段硬啃壳的伪代码。

## 2. L0：目录与旁路文件（永远先做）
```bash
node rea.mjs fs "某软件目录"
```

输出：文件清单与体积 Top、按扩展名归类的旁路文件、**每个文件按文件头实测的真实类型**（SQLite / ZIP / PE / ELF / RAR …）、**文本/配置文件的解码预览**，以及主文件 sha256 与编译产物特征。

两条实战要点：

- **主文件自动选取**：传目录时优先挑"带同名 `.config` 的可执行体"，否则排除 `vc_redist/chrome/setup/unins/update/安装` 后取最大。别手填，Windows 目录里最大的 exe 往往是 `VC_redist.x64.exe`。
- **`.cfg` 未必是二进制，常是 hex 文本**：实测 5 个 60 KB 的平台配置，看到的是 `7B0022007300790073...`，实为 **UTF-16LE JSON 的十六进制字符串**，解码后直接读到 `{"sys_config":[{"key":"SystemRunningStartHour","value":"9"...`。脚本对"可打印占比 >92% 且 80% 以上是 hex"的内容自动做 `HEX→UTF16/UTF8` 解码并打 `↳` 预览。

实战价值：这次一眼看到 `.fls` 的真实身份是 **SQLite**（头 `SQLite format 3`），5 个 `.cfg` 各 60 KB 是平台话术模板，`首次运行请安装/` 里躺着 `ChromeSetup.exe` 和 `VC_redist` —— 这三条直接推出了架构。

要点：

- **旁路文件常比主程序信息量大**：`.config` 的 `bindingRedirect` 会暴露 CefSharp 版本与 `x64/` 部署路径；`.log` 会暴露失败点。
- 扩展名不可信，一律按文件头判。

## 2.5 `pe`：PE 结构一眼看（不加壳也值）

```bash
node rea.mjs pe "样本.exe"
node rea.mjs pe 样本.dll --json
```

一次给出六样东西，都在**加密壳拦不到的地方**：

| 项 | 为什么值 |
|---|---|
| 节区表 + **搬空合计** | "虚拟大小有、文件大小 0"的节区会被标出来并算出合计 MB，加密布局一眼定性 |
| 资源树 | 逐条列出 `类型/ID/语言` 与大小，**自动探测内嵌 PE**（`RCDATA` 里塞整个 DLL 的壳很常见） |
| `VS_VERSIONINFO` | `FileDescription`/`CompanyName`/`OriginalFilename`/`Comments`——伪装与作者线索多在这里 |
| 清单 | `assemblyIdentity` 与 `requestedExecutionLevel`（是否要求管理员） |
| 导出 | 导出 DLL 名与函数名，**中文名按 GBK 解码**；exe 改名成 dll 的会把原始产物名泄出来；目录被壳破坏时明确报"不可信"，不喷乱码 |
| 交叉核对提示 | 按节名/资源特征给出下一步该看哪里 |

## 3. L1：裸字符串扫描（.NET 必备）

```bash
node rea.mjs strings "样本.exe"
node rea.mjs strings 样本.exe --regex "swipe_points|adb|cookie" --context 80
node rea.mjs strings 样本.exe --all          # 全量串落盘（默认不写，体积大）
```

三条通道一起扫，缺一条就漏一种软件：**ASCII**（英文端点、库名）、**GBK**（国产软件、易语言、Delphi 的中文——只按 UTF-8 解会全漏）、**UTF-16**（Windows 版本资源、清单、易语言常量）。

中文两条通道都过一道**噪声闸**：要求连续 ≥2 个汉字且常用字占比 ≥0.4，含替换符直接丢。实测 24 MB 加密体不加闸时 UTF-16 直出 8.7 万条假字，加闸后只剩 317 条。

输出除分类外还有 **中文串样本**（按"像人话"打分取前几条）——扫到没扫到一眼可辨。**加密体上这部分多是错位假字，能读出成句中文才说明那一段没被加密**，这条常识要写给用户。

内置分类：端点URL、IP与端口、本机服务、浏览器内核、自动化、脚本注入、授权激活、凭证与令牌、加密算法、数据存储、硬编码路径、平台特征。产物落 `strings-sweep.json`（含 `channels` 计数与 `cjk_sample`）。

**为什么必须有这一层**：REA 在 .NET 上 `user_strings` 实测返回 **0 条**（即使 `detail:"complete"`、`coverage:"complete"`），但裸扫能拿到全部硬编码端点与注入脚本。**结构靠 REA，内容靠裸扫。**

## 4. L2：托管元数据（.NET 路径）

```bash
node rea.mjs types "样本.exe"                                   # 清单 + 命名空间分布
node rea.mjs types 样本.exe --match "RecruitHelper.*" --batch 20  # 定向取方法
```

底层命令序列（手工走时按此顺序）：

1. `inspect_binary_hardening` / `inspect_pe_imports` —— 加壳、导入、imphash（秒级）
2. `inspect_managed_artifact` —— PE / COR20 / 元数据规模 / resources / MVID
3. `inspect_managed_members`（**不带** `type_names`，`detail:"summary"`）—— 只拿**计数**与 `parent_evidence_id`；`coverage` 会 `partial`，**这是正常的**
4. `inspect_analysis_view`：`source={kind:"retained-evidence",evidence_id:<parent>}`、`view={kind:"managed-members",collection:"types",offset,limit}` 翻页取全 —— **不要传 `retain_page`**（只对 evidence-json 页有效，传了直接 `invalid_request`）
5. `inspect_managed_members`（带 `type_names` + `detail:"complete"`）—— 定向取成员，`coverage` 变 `complete`

**第 3 步千万注意**：`detail:"summary"` 返回的是 `summary` 投影，有 `summary.reported_counts.types / metadata.table_row_counts / module.mvid`，**但没有任何类型行**。类型名只能走第 4 步翻页，行在 `normalized_result.page.rows[]`，字段 `full_name`。540 个类型实测 **3 页 × 200、6 秒**。

**第 5 步返回结构**：`normalized_result.methods` 是**数组**（不是 `{items:[]}`），每项含 `declaring_type / name / signature / body`；按 `declaring_type` 归组即得每类型方法。

## 5. L2'：原生路径

```bash
node rea.mjs ask open_binary '{"path":"C:\\Windows\\System32\\notepad.exe"}'
node rea.mjs ask list_procedures '{"detail":"summary"}'      # 首次 3~6 分钟，之后毫秒
node rea.mjs ask procedure_pseudo_code '{"procedure":"0x140001000"}'
node rea.mjs ask search '{"pattern":"http"}'
node rea.mjs ask --health                                    # 会话状态
node rea.mjs stop                                            # 释放会话
```

只读快看用轻量命令，别一上来全量：`inspect_binary_hardening`、`inspect_pe_imports`、`inspect_file_strings`、`inspect_pe_resources`。

拿不准参数先查契约，**不要凭记忆猜**：`ask --schema <工具>`、`ask --tools <关键字>`。

## 6. 常驻会话机制（四条实测硬事实）

1. **Windows 上必须由计划任务启动**（任务名 `REA_Serve`）。提权 shell 直调必 `provider_unavailable`：提权令牌下新建对象属主是 `BUILTIN\Administrators`，REA 自检要求属主精确等于当前用户 SID。Linux 无此限制，走 `systemd --user` 或独立进程。
2. **`--snapshot` 是假快照**：26 KB、不缓存 Ghidra 库、第二次反而慢 47 秒。别用。
3. **`REA_GHIDRA_CHECKPOINT_DIR` 在 Windows 无效**（官方限定 Linux/macOS）。它在 Linux 上实测只把 47 秒压到 33 秒（1.4 倍），**不是秒级的来源**——秒级来自会话复用。
4. **二次查询的盈亏平衡点就在第一次之后**：同一目标问第二遍就必须走常驻会话。Windows 实测 330.9 秒 → 0.14 秒，Linux 实测 38.4 秒 → 26 毫秒。

资源：常驻约占 100–200 MB，**空闲 15 分钟自动退出**。所有命令都必须在开头探测 `/health`，否则会像踩过的坑一样：服务已退，直连 HTTP 卡满超时。

- 就绪判断：`ask --health` → `{"ok":true,...,"tools":288}`
- 立即释放：`node rea.mjs stop`
- 日志：`doctor` 的 `hint` 同目录，Windows 在 `%LOCALAPPDATA%\rea-fast\rea-serve.log`，Linux 在 `~/.local/state/rea-fast/`

## 7. 已知限制（踩过的坑，别再试）

| 限制 | 表现 | 应对 |
|---|---|---|
| 元数据表示上限 64 MB | `inspect_managed_members` 全量 → `coverage: partial`，`methods` 空 | 必须 `type_names` 定向 + `detail:"complete"` |
| `detail:"summary"` 不含类型行 | 只有 `reported_counts.types` 等计数 | 类型名走 `inspect_analysis_view` 翻 `collection:"types"` |
| `user_strings` 在 .NET 上为 0 | 两种调用都拿不到字符串常量 | 用 `strings` 裸扫兜底 |
| `retain_page` 参数 | 只对 evidence-json 页有效，翻 managed 页报 `invalid_request` | 翻页时不要传 |
| `managed-members` 集合 | 只有 `types` 可翻，`methods`/`member_refs` 为空 | 方法靠定向调用拿 |
| REA 7.2.0 + JDK 21 | `provider_unavailable`，报错点名要 JDK 25+ | 装 JDK 25（Temurin / Zulu 均可） |
| 服务空闲自退 | 直连 HTTP 无响应，卡到超时 | 每段前置 `ask --health`；不可用时降级告警 exit 0 |
| 2 核 4 GB 机器 | Ghidra 分析时可用物理内存可跌到 50 MB | 原生大样本"十几分钟"是硬上限 |

## 8. 产物规范

按 `sha256` 前 12 位（**小写**）建目录，`<samplesRoot>/<sha12>/`：

```
probe.json            技术栈判定与路由
fs-sweep.json         目录与旁路文件
strings-sweep.json    分类字符串（可选 all_strings）
types-all.json        类型清单（完整 540 条）
members-batch-NN.json 定向成员原始返回
members-summary.json  每类型方法数与方法名
```

传目录时主文件也归到这个 `<sha12>` 下，所以"目录侦察"和"样本侦察"的产物永远落同一个文件夹。

## 9. 汇报口径（两套，别混）

**原生**：函数总数、覆盖率是否 `complete`、关键函数地址 + 反编译片段、可疑字符串/URL。

**托管**：类型数、命名空间分布 Top、程序集引用（哪几个第三方库）、关键类型与它们的方法名、硬编码端点、旁路文件结论。

永远不要直接把 Evidence JSON 贴给用户。先给结论（它是什么、怎么工作），再给证据表，最后给"还能往哪挖"的选项。

## 10. 实测基线

| 目标 | 数据 |
|---|---|
| `where.exe`（60 KB，197 函数，Windows） | CLI 每次 263 s；常驻首次 330.9 s，第二次 **0.14 s**，`procedure_pseudo_code` 1.79 s |
| `where.exe` `--snapshot` | 26.8 KB，第二次 310.7 s（比 CLI 还慢） |
| 5.2 MB .NET 样本 | `inspect_binary_hardening` 17.7 s / `inspect_pe_imports` 0.16 s / `inspect_file_strings` 3.4 s（冷）/ **0.4 s（复用）** |
| 该样本元数据 | 540 类型 / 5,495 方法 / 853 KB metadata / 2.1 MB resources / 25 程序集引用 |
| 同一 5.2 MB .NET 样本（脚本实测） | `probe` 约 12 s / `fs` 17 文件 <1 s / `strings` 15,137 串 **4.9 s** / `types` 清单 540 类型 **6 s** / 定向 2 类型 14 方法 **2.5 s** |
| `ls.bin`（138 KB ELF，Linux） | CLI 47~50 s/次（无缓存收益）；checkpoint 33 s；MCP 首次 38.4 s → **26 ms** |
| 43 KB .NET（`AddInUtil.exe`） | `probe` <1 s；`inspect_file_strings` 17.6 s 冷 → 0.4 s 复用；`types` 6 类型 1.2 s；定向 2 类型 16 方法 0.4 s |
| **23.9 MB 易语言 + 国产 QVMP 加密壳**（`抖音群控.qp.exe`，v2.3.1 新基线） | `probe` **3.24 s** / `pe` **2.33 s** / `fs` 7 文件 **1.59 s** / `strings` 45,619 串 **2.5 s**（进程内；命令行含启动约 3.8 s）/ `pe` 同级 `Jockter2` 1.45 s、`ezd.dll` 1.66 s —— **6 条命令合计 14.07 s**，出齐"壳族 + 搬空 22.26 MB + 资源/版本/导出/内嵌 PE + 目录 + 三通道字符串" |
| 同上，与 v2.2.2 对比 | `strings` 由 **1.0 s / 46,914 串** 变为 **2.5 s / 45,619 串**：多花的 1.5 s 是 GBK + UTF-16 两条中文通道（每条都要走全文件并过常用字闸）；其余命令旧版没有对应物，等量工作当时靠临时脚本多轮补，无法折算成秒 |
| 中文通道的降噪与开销（同一样本实测） | 不加闸 UTF-16 直出 **87,225 条**假字；加常用字闸后 **317 条**，其中就有真串"本程序使用易语言编写"。GBK 通道若对 133 万个候选段全解码要 **+2 s**，改成"先按汉字区（前导 `B0-F7` + 尾 `A1-FE`）够 2 对再解码"后降到 **约 1 s**，产出 6,903 条（`配置.ini` 25 行仍逐条读对） |

**结论：二次查询的盈亏平衡点在第一次查询之后。** 同一目标问第二遍，就必须走常驻会话。

## 11. 脚本索引

| 文件 | 作用 |
|---|---|
| `scripts/rea.mjs` | 唯一入口：`probe` / `pe` / `fs` / `strings` / `types` / `ask` / `doctor` / `install` / `serve` / `stop` |
| `scripts/lib/config.mjs` | 平台与依赖探测（node 版本择优、rea 定位、Ghidra/JDK 扫描、端口避让、产物目录） |
| `scripts/lib/format.mjs` | PE / ELF / Mach-O 头与节表解析、导入表、DT_NEEDED、熵、魔数 |
| `scripts/lib/table.mjs` | 技术栈判定表与路由建议（本包唯一不可替代的东西） |
| `scripts/lib/probe.mjs` | 定型命令：串起格式、指纹、导入表、路由、落盘 |
| `scripts/lib/scan.mjs` | L0 目录侦察 + L1 字符串分类（ASCII / GBK / UTF-16 三通道） |
| `scripts/lib/peview.mjs` | `pe` 子命令：节区搬空、资源树、版本信息、清单、导出、内嵌 PE |
| `scripts/lib/managed.mjs` | L2 类型清单 / 命名空间 / 分批定向取成员 |
| `scripts/lib/mcp.mjs` | 常驻服务本体、客户端、按平台注册服务 |
| `scripts/config.json` | 端口、任务名、上限；路径由探测后回写 |

## 12. 改完脚本后的五分钟自检

按顺序跑一遍，五条都通说明链路完好（示例用任一 .NET 样本）：

```bash
node rea.mjs probe "样本.exe"          # 期望: 技术栈 = .NET，导入表 = 1 个 DLL（mscoree）
node rea.mjs probe "某个安装包.exe"     # 期望: route=container + 容器类型 + overlay 占比
node rea.mjs probe "某个加壳.exe"       # 期望: 壳族一行按节名分岔（UPX / VMP / QVMP / MiTU），不是笼统"疑似加壳"
node rea.mjs fs "某软件目录"            # 期望: 主文件 = 目标 exe、.cfg 出现 ↳ 预览
node rea.mjs strings "样本.exe"         # 期望: 几秒出 12 类、IP 类目无 1.0.0.0、中文串样本里能读出人话
node rea.mjs pe "样本.exe"              # 期望: 节区/资源/版本信息/清单四段齐、内嵌 PE 能认出来
node rea.mjs types "样本.exe" --match "某类型名" --batch 5
```

自检要点：`strings` 的 IP 类目若又出现 `1.0.0.0 / 17.4.0.0`，是版本号漏过滤；中文通道若把 UTF-16 假字刷满屏，是常用字闸被绕过；`strings` 对 GBK 文本（`.ini`/`.cfg`）应能读出成句中文，读不出就是 GBK 通道坏了；`pe` 若把资源 ID 显示成 `ICON/3/CURSOR/1`，是"类型名"套到了第二层；`types` 若"类型数 540 但方法数全 0"，是 `methods` 当成了 `{items:[]}` 解析；`probe` 对安装包若给出 `route=native`/`delphi` 而不是 `container`，是容器判定被后面的规则抢先了（容器规则必须排在 `delphi`/`native` 之前）。