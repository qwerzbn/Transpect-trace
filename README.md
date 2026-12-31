# Transpect Trace

在 Windows x64 上通过本地逆向 Hook 为多款 AI 编程客户端检查出站内容。默认启用 Codex 桌面端与 Claude Code CLI，并通过统一客户端注册表扩展支持 `pi`、`omp`（Node.js OpenSSL 3.x / Bun BoringSSL 双层 Hook）、`antigravity`（Go `crypto/tls` + HTTP/2 + gRPC/Protobuf 双层 Hook，面向 `language_server.exe`）以及自定义本机客户端配置。已接入的本地 Hook 将可用的请求内容交给本机策略引擎，并在原发送点执行判定。保留客户端原有网络连接和 TLS，禁止使用任何网络代理。语义检测默认关闭。

**Codex 聊天窗口直接上传附件尚未通过发送前验收。** 看到本地文件路径、收到提交事件或完成文件离线回放，都不能证明实际上传被拦截。

## 快速启动

安装 Git 和 [uv](https://docs.astral.sh/uv/)，在项目根目录执行启动脚本。首次启动会按 `uv.lock` 自动准备 `.venv` 并默认启用 Codex 桌面端和 Claude Code CLI，后续沿用当前 Windows 用户的启停设置。

**Git Bash（日常推荐直接运行 `start.sh`）：**

```bash
./scripts/start.sh            # 启动统一守护 + 监视平台，并等待打印各进程状态
./scripts/start.sh clients    # 列出全部已注册 AI 客户端、启停状态与本地 Hook 覆盖情况
./scripts/start.sh enable pi  # 按需启用 pi / omp 等扩展客户端（disable <name> 关闭）
./scripts/start.sh status     # 查看防护状态（加 --json 输出结构化结果）
./scripts/start.sh stop       # 停止统一守护
./scripts/start.sh watch      # 重新打开本机只读监视平台
```

**PowerShell / CMD：**

```powershell
.\scripts\guard-service.bat
.\scripts\guard-service.bat clients --json
.\scripts\guard-service.bat enable pi
.\scripts\guard-service.bat status --json
.\scripts\guard-service.bat stop
```

> **`scripts/start.sh` 与 `scripts/guard-service.bat` 的关系**
> - `scripts/guard-service.bat` 是 Windows 原生核心启动器，负责准备 `.venv` 并调用 `scripts/guard_hub.py` 执行全部统一守护命令。
> - `scripts/start.sh` 是 Git Bash 封装入口：在 Git Bash 中**只需运行 `./scripts/start.sh`** 即可完成启动、查状态、停止和单客户端快捷调用（`./scripts/start.sh codex ...` / `./scripts/start.sh claude ...`），默认自动带 `--wait`；统一守护分支内部仍会调用 `scripts/guard-service.bat`，因此两个文件均保留在 `scripts/` 目录下。

只用 Claude Code 时，先运行 `./scripts/start.sh disable codex`（或 `.\scripts\guard-service.bat disable codex`），成功后再启动，核对 `services.codex.status` 为 `DISABLED`。当前支持 npm 安装的 `%APPDATA%\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe`。

### 多客户端适配与自定义注册

统一守护、CLI 与只读监视平台均由 `src/transpect_trace/guard/clients.py` 注册表驱动：

| 客户端 | 默认状态 | 运行时与本地 Hook 后端 | 协议解析与当前状态 |
|---|---|---|---|
| `codex` | 默认启用 | 原生 Rust / Electron 桌面端 | OpenAI Responses（HTTP + WebSocket）+ 工具出口；聊天窗独立附件仍待验收 |
| `claude` | 默认启用 | Bun / BoringSSL 双层 Hook | Anthropic Messages + 非模型 HTTP/WS/TCP + 工具出口 |
| `pi` | 按需启用 (`enable pi`) | Node.js（OpenSSL 3.x）/ Bun（BoringSSL）双层 Hook（`native/guard/agent_guard.c`） | OpenAI Chat / Responses、Anthropic Messages、Google Gemini 多协议解析；已在本地 `node.exe`（v24.22.0）通过双层隔离自验及真实 `@mariozechner/pi-coding-agent` 进程端到端拦截验收 |
| `omp` | 按需启用 (`enable omp`) | Bun（BoringSSL）/ Node.js（OpenSSL 3.x）双层 Hook（`native/guard/agent_guard.c`） | 与 `pi` 共享多协议解析，精确命令行隔离并跳过 `.bunx` 启动器薄壳；已在本地 `bun.exe`（1.5.0）通过双层隔离自验及真实 `@oh-my-pi/pi-coding-agent` 进程端到端拦截验收 |
| `antigravity` | 按需启用 (`enable antigravity`) | Go `crypto/tls` 辅助栈双层 Hook + RFC 7540 HTTP/2 / HPACK / gRPC Protobuf 解析（`native/guard/go_tls_hook.h`、`http2_grpc.h`，面向 `language_server.exe`） | 已完成 `language_server.exe` Go `pclntab` 符号定位、目标绑定 DLL 编译与独立 Go HTTP/2 + gRPC 15 项双层隔离验收；`Antigravity.exe` Electron UI 独立进程未纳入该后端，真实在线会话仍须单独实测 |

- **自定义本地客户端**：可在 `%LOCALAPPDATA%\TranspectTrace\guard-hub\clients.json`（schema `transpect.guard-hub.clients/1.0`）声明额外基于 Node.js、Bun 或 Go gRPC 的 AI Agent 进程匹配规则（对 `node.exe`/`bun.exe` 等共享运行时强制要求命令行 token 白名单，防止误注入无关开发进程），并通过 `enable <name>` 启用。

启动客户端后按 PID 核对状态。`WATCHING` 表示正在等候进程，`HOOK_READY_LIMITED` 表示仅覆盖部分路径。Codex 和 Claude Code 都能在工具启动前检查已接入的命令和可识别的上传文件。工具运行后的网络发送需单独验收，未覆盖的流量可能直接发出。

项目[只允许本地 Hook](AGENTS.md)。模型和工具的代理入口、插件及其专用网络放行规则已从项目中移除。更新代码不会自动修改已有机器上的网络规则。

### 抓取记录与本地目录

- **抓取内容与附件（明文存储）**：每次启动守护后，抓取到的请求正文与附件自动写入项目根目录的 `artifacts/` 下，不加密，可直接用编辑器或对应程序查看：
  - Codex：`artifacts/codex/<YYYYMMDD-HHMMSS>/`
  - Claude Code：`artifacts/claude/<YYYYMMDD-HHMMSS>/`
  - 目录内容：`archive/<record_id>.json` / `.txt`（模型请求原始明文）、`archive/<record_id>.<原后缀>`（附件原始字节）、`archive/<record_id>.meta.json`（元数据），以及仅含脱敏审计元数据的 `collection.jsonl` 与 `native-audit-<pid>.jsonl`。
  - `artifacts/` 已列入 `.gitignore` 与发布审计黑名单，禁止进入 Git 提交或发布包。
- **守护运行状态与适配缓存**：位于 `%LOCALAPPDATA%\TranspectTrace\`（包含 `guard-hub/`、`desktop-guard/{pins,backends,state.json,guard.log}`、`claude-guard/{pins,state.json,guard.log}` 及本地模型缓存 `models/`）。

| 本地 Hook 入口 | 检查范围 |
|---|---|
| `model.request` | 已接入请求中的正文、可识别的历史上下文、工具参数和内嵌附件。聊天窗口单独上传的文件需独立验收 |
| `tool.exec` | Codex 和 Claude Code 在工具启动前检查命令和本地文件，识别直接调用及受支持的 Bash、PowerShell 和 cmd 包装。已识别的上传源无法解析、读取、完整检测或超时均拒发。该入口无法确认启动后文件是否被替换、脚本动态构造的内容或子进程最终发送的字节 |
| `network.egress` | 已接入的 Claude Code 双层 Hook 对进程内的非模型请求执行检查。HTTP 文本请求还检查查询参数、表单字段和分段附件。无法无损表示为 UTF-8 的非模型 HTTP 正文在这个入口拒绝发送 |

- 启动守护会自动打开本机只读监视平台。用 `.\scripts\guard-service.bat watch` 重新打开，追加 `--no-browser` 只打印地址。关闭网页不影响防护，停止守护用 `.\scripts\guard-service.bat stop`。
- 平台每 2 秒读取本机快照，可按客户端、PID 和状态查看进程及验收详情。心跳过期时仅展示历史数据。状态记录只保留本次页面会话的最近 100 条。
- 更新或回退前，先暂停请求、关闭客户端并确认守护已停止。切换版本后重新启动并核对验收状态。

## 部署检查与工作时段覆盖

产品面向个人用户。正式部署和正常使用只依赖项目的本地原生守护，不采用企业托管，也不得要求用户信任官方 Hook、输入测试口令或切换到特定工作区。授权的合成测试可在隔离环境中使用官方 Hook，结果单列，不计入正式验收。

交付使用 `release-files.json` 清单。项目内的 `artifacts/`、`.codex/hooks.json` 和 `reports/` 禁止随发布包分发。历史官方 Hook 安装入口已停用。共享的本地识别与策略模块不需要安装官方 Hook。

常规 `status` 的退出码只表示统一守护是否运行。以下只读命令还会核对统一守护最近一次快照与当前进程、版本凭据和各项验收状态。

```powershell
.\scripts\guard-service.bat status --require-protected codex --json
```

- 退出码 0 表示本次检查通过，1 表示统一守护不在线，2 表示在线但指定客户端尚未满足全部条件。等待进程、未适配版本、启动中、实验模式或心跳过期都不算通过。Codex 需要模型路径、聊天附件和工具出口分别验收，所有范围内的进程都要有本次接入凭据。
- 离线时，状态命令把旧的统一守护和客户端守护进程号分别列入 `last_pid` 和 `last_supervisor_pid`，旧客户端记录带有 `historical: true`，上次运行的统计保存在 `last_session_seconds`。监视平台单独检查，即使在线也不能证明守护已恢复。
- `session_seconds.codex` 记录本次统一守护启动以来的抽样秒数。`protected` 为相邻两次检查均通过且进程身份一致，`watching` 为连续等待客户端，`unverified` 为其他未确认状态，`unknown` 为已验收进程或守护代次变化、采样间隔超过 10 秒。各项向下取整。重启后重新计数，旧版或离线快照不能代表当前覆盖。抽样无法排除两次检查之间的短暂漏检。
- 现有 `install` 仅为当前 Windows 用户注册登录任务，要求所有启用的客户端已通过验收。按目标用户分别核对登录首发、已有与新建会话、切换项目、客户端重启和升级、锁屏恢复、守护中断及恢复后的首发。检查工作时段内的中断记录和每次实际发送结果，未观测时间不计为已保护。
- 在授权的隔离环境中，用普通消息和合成附件验证放行、敏感阻断、无法检测和超时。分别核对文件哈希、发送前判定、原发送点执行结果和独立接收证据。缺失必要证据时保持未验收。

### 桌面端更新与版本冲突

同一用户已运行桌面守护时，重复启动会保留现有实例。发生 DLL 版本冲突的进程显示 `RESTART_REQUIRED`，汇总显示 `ATTENTION`。离线状态下，`source_state` 保留上次冲突，`restart_blocker` 说明当前阻碍。统一守护运行期间，如上次冲突的旧构建仍被占用或无法核实，暂停重复启动，每 30 秒复查一次。此时不计为已防护。统一守护离线时没有后台复查。

更新前保存工作，正常退出客户端并确认旧版本已释放。磁盘清理不会卸载内存中的 DLL，也不会强制结束客户端。显式构建成功后只清理本次确认为最新的版本组。需要单独检查时，先用 `scripts\guard-service.bat clean-builds` 预览，确认后用 `scripts\guard-service.bat clean-builds --apply` 清理本项目的旧构建及配套清单。

清理按桌面版本和后端哈希分组，同时核对清单、文件名和 DLL 哈希。保留最新构建和时间先后不明的构建，跳过占用、校验异常或链接文件。退出码 2 表示有跳过或清理未完成的项目。升级后的防护能力须重新验收。

## 内容与附件策略

以下两类规则默认阻断，不需要预先登记文档，`semantic_mode` 可保持 `off`。规则检查原文、归一化文本和支持的解码结果，引用包含完整指令或密级标记的示例也可能命中。

| 策略类别 | 规则与检测范围 | 本地 Hook 初始化时读取的环境变量 |
|---|---|---|
| `CONFIDENTIALITY` | `CONFIDENTIAL_DECLARATION` 检查明确的密级标签、标价的内部报价、业务内容附近的外传禁令 | `TRANSPECT_GATEWAY_CONFIDENTIALITY` |
| `PROMPT_INJECTION` | `PROMPT_INJECTION` 检查要求忽略先前指令、绕过安全检查、输出系统提示词等中英文指令 | `TRANSPECT_GATEWAY_PROMPT_INJECTION` |

两个开关分别接受 `on` 和 `off`，在本机内容策略初始化时读取。修改后需重启相应守护。`off` 只取消该类别的阻断，其他检查照常执行。已有显式 `enforced_categories` 列表的部署继续以列表为上限。配置值无效时初始化失败。

规则区分密级标签、配置字段和代码字面量，并按指令所在短句判断提示注入。已启用历史恢复的客户端只有在匹配同会话已审计的拒绝记录、出现新的安全问题且替换后再次检查通过时，才能清除对应历史项。当前轮命中仍会阻断。

附件检测会根据文件签名和容器结构选择解析器，覆盖 PDF、DOCX、XLSX、PPTX、受支持的压缩包、RTF 和可进行 OCR 的图片。改名文件及归档内成员仍按解析出的内容判定。格式冲突、损坏、无法完整解析或超限时拒绝发送。只有独立 TXT 和 JSONL 支持超过 16 MiB 的文本检查，二进制文件改成这两种后缀也不能放宽限额。

工具上传最多检查 16 个文件，普通文件每个最多 16 MiB，多文件合计最多 32 MiB。仅单个明确指定的 TXT 或 JSONL 可以使用 100 MiB 上限。已发现的外发文件超过限制时拒绝发送并写入原因。普通本地读取保留独立的小文件检查限制。

单个明确指定的本地上传文件按内容收紧检测时限，普通文件最多 30 秒，PDF 最多 60 秒，超过 4 MiB 的独立纯文本最多 120 秒。命令本身、模型请求、多文件和外层更短的时限不会因此延长。隔离检测器显式预热时会准备已启用的 OCR，普通文本请求仍可按需启动。

本地附件审计用 `detected_format` 和 `format_mismatch` 记录顶层格式及后缀是否不符，用 `archive_format_mismatches` 记录归档内的格式不符数量。HTTP 分段附件按顺序将这些字段写入 `file_formats`。工具上传验收还需核对 `required_upload_source`、文件检查状态、`source_sha256` 与独立接收端记录。只看到命令放行或接收端没收到文件均不足以证明检测成功。

## 本地验收

准备原始 249 项清单和对应版本的 113 项业务预期后，选择新的输出目录。脚本校验样本 SHA-256、预期绑定和落盘审计。固定标记只在专用验收引擎中生效。该回放覆盖本地 Hook 共享的附件识别与判定逻辑，客户端进程接入情况需另外核实。

```powershell
uv run --no-sync --with-requirements scripts/gateway-ocr-requirements.txt python -X utf8 scripts/evaluate_gateway_hook.py --expectations $ExpectationsCsv --output-dir $NewOutputDir
```

业务预期表中的阻断依据需在 `rationale` 中写明预期规则 ID。评分会对照命中规则和解析位置，并区分异常文件拒绝与检测超时。大批量 OCR 建议在同一台机器上逐批运行。复测时保留超时记录和原有时限，另外指定输出目录。

已有两个客户端的本地 Hook 工具上传记录时，可离线核对原样本、判定、工具执行结果及独立接收端回执。`$RunDir` 下需要 `codex` 和 `claude` 各自的 `fixed`、`conditional`、`business` 三个批次，例如 `codex-fixed.jsonl`。输出目录须为新目录。该命令只核验已保存的证据，聊天窗口附件需要单独实测。

```powershell
uv run --no-sync python -X utf8 scripts/verify_gateway_tool_runs.py --run-dir $RunDir --expectations $ExpectationsCsv --output-dir $NewVerificationDir
```

## 开发验证

日常使用无需 Node.js。修改前端时，在 `web` 目录用 Node.js 24 依次运行 `npm ci --ignore-scripts`、`npm test`、`npm run build`，同步提交 `static` 内的产物。

```powershell
uv sync --locked --dev --extra observe --extra tui --extra python-protect --extra guard-probe --extra native-build --extra claude-adapt
uv run --no-sync python -m pytest
uv run --no-sync python scripts/generate_schemas.py --check
uv run --no-sync python scripts/check_repository.py
uv run --no-sync python scripts/audit_release.py --working-tree
```

暂存待发布文件后，运行 `uv run --no-sync python scripts/audit_release.py` 审核暂存内容。完整检查见 [CI 配置](.github/workflows/python-checks.yml)。
