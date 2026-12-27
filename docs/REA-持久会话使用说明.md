# REA 持久会话 · 使用说明

一个常驻服务把分析结果留在内存里，**同一目标只分析一次，之后每次查询毫秒级**。这份文档只说怎么用和能到什么效果；为什么能这样、踩过哪些坑，见 [`REA-持久会话技术说明.md`](./REA-持久会话技术说明.md)。

## 效果（实测）

| 场景 | 一次性调用 | 持久会话 |
|---|---|---|
| `where.exe`（60 KB / 197 函数，Windows）第 1 次 | 263 秒 | 331 秒（一次性付完） |
| 同一目标第 2 次及以后 | 263 秒 | **0.14 秒** |
| 反编译一个函数 | 重跑一轮 | **1.79 秒** |
| `ls`（138 KB ELF，Linux）第 1 次 / 第 2 次 | 47 秒 / 47 秒 | 38.4 秒 / **26 毫秒** |

分析一个项目要来回问几十次，盈亏平衡在第 1 次查询之后就过了。换目标 = 重新付首次成本，这是会话模型决定的。

## 怎么用

```bash
# 会话状态（没起就自动拉起）
node scripts/rea.mjs ask --health

# 查工具名（288 个）
node scripts/rea.mjs ask --tools procedure

# 看某个工具要什么参数
node scripts/rea.mjs ask --schema procedure_pseudo_code

# 打开目标（一个目标只做一次）
node scripts/rea.mjs ask open_binary '{"path":"C:\\Windows\\System32\\notepad.exe"}'

# 列函数（第一次慢，之后毫秒级）
node scripts/rea.mjs ask list_procedures '{"detail":"summary"}'

# 反编译指定函数
node scripts/rea.mjs ask procedure_pseudo_code '{"procedure":"0x140001000"}'

# 主动释放内存
node scripts/rea.mjs stop
```

## 用的时候要知道的四件事

1. **空闲 15 分钟自动退出**（4 GB 的机器养不起常驻 Ghidra）。下次调用自动重新拉起，重新拉起意味着再付一次首次成本。
2. **换目标 = 重新付首次成本**。同一目标连续问才享受毫秒级。
3. **函数地址要往严里取**，别拿第一个匹配到的 `0x...`（可能命中镜像基址而不是函数入口）。
4. **服务由注册器拉起**，不要手动启停：Windows 是计划任务 `REA_Serve`，Linux 是 `systemd --user` 单元（无 systemd 则独立进程 + pidfile）。

## 文件

| 文件 | 作用 |
|---|---|
| `scripts/rea.mjs` | 唯一入口，`serve` 子命令即常驻服务本体 |
| `scripts/lib/mcp.mjs` | 服务实现、客户端、按平台注册 |
| `scripts/config.json` | 端口 / 任务名 / 上限（路径由探测回写） |
| `rea-serve.log` | 服务日志，每次调用耗时都记在这里（Windows `%LOCALAPPDATA%\rea-fast\`，Linux `~/.local/state/rea-fast/`） |

端口默认 `9471`，只监听 `127.0.0.1`。
