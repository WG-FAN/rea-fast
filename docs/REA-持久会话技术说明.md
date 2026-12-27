# REA 持久会话 · 技术说明

面向维护者。用户怎么用看 [`REA-持久会话使用说明.md`](./REA-持久会话使用说明.md)。

## 机理

一个常驻 Node 进程持有一条 MCP 会话，Ghidra 的导入结果、provider 绑定、反编译缓存都活在这个进程里。HTTP 暴露 `/health` `/tools` `/schema` `/call` `/shutdown`，客户端往 `/call` 发一条工具调用即可。

时间账（`where.exe`，60 KB，197 函数，Windows）：

| 步骤 | 耗时 |
|---|---|
| open_binary（导入 + 绑定 provider） | 24.77 s |
| list_procedures 第一次（真正触发全量分析） | 330.87 s |
| list_procedures 第二次（复用会话） | 0.14 s |
| procedure_pseudo_code（复用会话） | 1.79 s |

同样的东西在 Linux 上（`ls`，138 KB ELF）：

| 方式 | 耗时 |
|---|---|
| CLI 冷调三次 | 50.2 s / 47.6 s / 47.3 s（**无缓存收益**） |
| 开 checkpoint，三次 | 47.0 s / 33.3 s / 33.1 s（1.42×） |
| MCP 会话第 1 次 / 第 2 次 | 38.4 s / **26 ms** |

**结论：毫秒级来自会话复用，与平台无关。** checkpoint 是磁盘级缓存，只值 1.4 倍，不是秒级的来源。

口径要分清：263 s 与 0.14 s 不是同一条时间线——前者是冷调命令行，后者是服务已就绪的一次元数据查询。拿"快 1900 倍"对外讲会被人挑刺，正确的三档归因是：**选对路径**（本包的贡献）、**进程复用**（REA 常驻的功劳）、**降级不阻塞**（本包的贡献）。

## 关键约束（都踩过）

1. **Windows 上必须由计划任务启动，不能提权 shell 直起。** 提权令牌下新建对象属主是 `BUILTIN\Administrators`，而 REA 自检要求属主精确等于当前用户 SID，于是 `provider_unavailable`。任务名 `REA_Serve`，入口指向 `node <技能>/scripts/rea.mjs serve`。
2. **`schtasks /change /tr` 在跨账号任务上会弹 run-as 密码并失败**，改入口要用 `/create /tr ... /f` 覆盖。
3. **`--snapshot` 是假快照**：26 KB、不缓存 Ghidra 数据库，第二次反而慢 47 秒。别用。
4. **`REA_GHIDRA_CHECKPOINT_DIR` 在 Windows 上无效**（官方限定 Linux/macOS）；即便在 Linux 也只有 1.42×。
5. **REA 7.2.0 要求 JDK 25+**，JDK 21 直接 `provider_unavailable`，报错会点名 `Update JAVA_HOME to ... JDK 25 or newer`。
6. **空闲 15 分钟自动退出**，这是内存约束（4 GB）下的硬设定，不是可调参数。
7. **一个目标一条时间线**：`open_binary` 换目标会重置会话里的分析对象，库不再复用，首次成本重算——这是会话模型决定的，不是 bug。
8. 纯 CLI 的 `--format md` 输出只有溯源信封，实质内容得走 MCP 的 `list_procedures` / `procedure_pseudo_code` / `analyze_function`。

## 平台差异（代码里怎么处理的）

| 关注点 | 处理方式 |
|---|---|
| 服务注册 | `schtasks` / `systemd --user` / 独立进程 + pidfile，`serviceKind()` 自动选 |
| 目标格式 | `format.mjs` 同时解析 PE（节表 + 导入表）与 ELF（节表 + `DT_NEEDED`）、Mach-O（load commands） |
| 判定判据 | 同一套完整令牌指纹，PE/ELF 通用；兜底证据换成"导入表 / 依赖库是否正常" |
| 端口 | 被占先看 `/health` 确认是不是自己，否则顺延，最多 20 次 |
| node 选择 | 按 REA 门槛择优（PATH 里常混着旧 node），选中的路径写进 config 供服务复用 |
| JDK | 扫 Zulu / Temurin / `/usr/lib/jvm` / `~/tools`，逐个跑 `java -version` 取主版本，**只认 25+** |
