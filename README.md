# Transpect Trace

Windows 上的 Agent 数据防泄漏工具。常驻监视器统一管理 **Codex 桌面端** 和 **Claude Code CLI** 两个守护进程；客户端升级到新版本时，可在本机自动完成「静态重定位 → 编译专用 DLL → 零外发隔离自验 → 验证通过热切换」。受支持的出站请求在发送前完成内容检查与加密审计，当前轮次命中敏感策略时直接拒绝，后续正常对话可自动脱敏历史后继续。

## 快速启动

在 Windows x64 上安装 Git 和 [uv](https://docs.astral.sh/uv/getting-started/installation/)，拉取 `release` 分支后，在项目根目录打开 PowerShell。开关按 Windows 用户保存在本机，新电脑或新账户默认启用两个客户端。**若只部署 Claude Code，须先关闭 Codex，再启动统一守护。**

```powershell
.\guard-service.bat disable codex
if ($LASTEXITCODE -ne 0) { throw "未确认 Codex 已关闭，停止部署" }
.\guard-service.bat
if ($LASTEXITCODE -ne 0) { throw "守护启动失败" }
.\guard-service.bat status --json
```

需要同时使用两端时，首次运行可直接执行 `.\guard-service.bat`。已有关闭标记会继续生效。只部署 Claude Code 时，先确认 `services.codex.status` 为 `DISABLED`。当前支持的 Claude Code 程序位于 `%APPDATA%\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe`。其他安装位置可能显示 `OUT_OF_SCOPE`。手动启动 Claude Code 后再次查状态，按实际 PID 核对是否接入。`WATCHING` 仅表示在等待目标进程，`HOOK_READY_LIMITED` 表示覆盖仍有限。

更新已运行的部署时，先暂停发送请求，关闭客户端，执行 `.\guard-service.bat stop` 并确认原守护退出，再更新代码和启动。重复运行 `start` 会保留原进程，不会重新加载新源码。旧验收凭据可能需要重验。

首次启动自动按 `uv.lock` 准备运行与编译环境（含 `--extra native-build --extra claude-adapt`）。守护器只为已启用的客户端自动适配新版本，手动关闭的客户端在重启后仍保持关闭。监视窗独立运行，关闭启动终端后仍可查看状态。Git Bash 可用 `./start.sh`。[监视、状态和主动停止](docs/development/unified-monitor.md)

| 操作 | Windows 命令 |
|---|---|
| 启动或连接到已有监视器（含自动适配） | `.\guard-service.bat` |
| 查看双客户端状态 | `.\guard-service.bat status` |
| 获取 JSON 状态 | `.\guard-service.bat status --json` |
| 单独关闭客户端防护，保留其他客户端运行 | `.\guard-service.bat disable codex`（或 `disable claude`） |
| 打开只读监视窗 | `.\guard-service.bat watch` |
| 停止统一守护 | `.\guard-service.bat stop` |
| 手动触发 Claude Code 新版本自动适配 | `.venv\Scripts\python.exe scripts\claude_guard.py adapt` |
| 手动触发 Codex 桌面端新版本自动适配 | `.venv\Scripts\python.exe scripts\desktop_guard.py adapt` |

## 能力与覆盖边界

| 客户端或路径 | 当前实现与已验证范围 | 状态与边界 |
|---|---|---|
| **Claude Code CLI** | `claude-auto-adapt/3` 要求 BoringSSL 加密前检查与 WinSock 发包检查的双层方案通过全部 10 项隔离自验。兼容单层方案的 9 项自验和固定版的 17 项验收只能证明模型路径。 | 双层检查限于 `claude.exe` 进程内。外部工具（如 `curl`、`git`）的出口还需独立验收，缺少任一项时最高为 `HOOK_READY_LIMITED`。 |
| **Codex 桌面端** | 支持同代码重签名派生和 Rust ABI 自动适配。`desktop-auto-adapt/2` 要求 HTTP、WSS 各通过 7 个阶段的隔离自验。[预置版本配置](deploy/desktop-guard/) | 目前没有独立的工具出口验收凭据，模型路径接入后最高为 `HOOK_READY_LIMITED`。本地版本配置位于 `%LOCALAPPDATA%\TranspectTrace\desktop-guard\pins\`。 |
| **Claude 显式代理路线（可选）** | `./start.sh claude proxy ...` 提供显式本地代理路由，可返回自定义 HTTP 策略拒绝文案 | 需按需额外同步 `--extra claude-proxy` |

旧版验收凭据需要重验。定位或自验失败时不切换到新版本，尚未接管的进程仍可能直接发送。请查看每个进程的版本、接入时间和验收状态。[Codex 26.1111.2228.0 历史实机记录](docs/validation/2026-11-18-codex-compression-and-session.md)

`.\guard-service.bat install` 仅在至少启用一个客户端且所有启用端当前均为 `PROTECTED` 时安装登录自启。已关闭端不参与验收，安装也不会重新启用它。

## 架构与代码位置

| 层 | 职责 | 代码 |
|---|---|---|
| 启动和运维 | 加载锁定环境、管理两个守护器、显示状态并恢复异常退出的组件 | [Windows 入口](guard-service.bat) · [监视器](src/transpect_trace/guard/hub.py) |
| 自动适配与编译 | 静态重定位目标函数与 ABI、调用 `ziglang` 绑定哈希编译专用 DLL、执行零外发隔离自验并签章 | [Claude 适配](src/transpect_trace/guard/claude_adapt.py) · [Codex 适配](src/transpect_trace/guard/desktop_adapt.py) |
| 客户端接入 | 核对版本与入口字节前缀，通过 BoringSSL + WinSock 双层门控或 Codex 写入钩子提交本机检查 | [Native 组件](native/guard/) · [守护与管道](src/transpect_trace/guard/) |
| 内容策略 | 拆解模型对话与普通出站流量条目、识别敏感内容、执行阻断与等长历史脱敏 | [内容引擎](src/transpect_trace/protect/content_dlp.py) · [请求判定](src/transpect_trace/protect/native_collection.py) · [Claude 共享策略](src/transpect_trace/protect/claude_policy.py) |
| 证据与审计 | 加密归档请求，按请求或工具调用关联决策记录及 ETW 进程、文件、网络事件 | [归档](src/transpect_trace/protect/archive.py) · [行为审计](src/transpect_trace/behavior/) |
| 发布与验证 | 按清单审计暂存代码和二进制测试样本，验证结构、公开接口与测试 | [发布清单](release-files.json) · [持续集成](.github/workflows/python-checks.yml) |

长文本检查在一次请求内复用相同文本块的预筛结果。原文和规范化文本只在少量位置有差别时，共同的部分可以复用。某条规则出现候选特征时，引擎仍在完整文本上匹配。会话内复用已检查条目的机制独立于这项分块优化。[实现与基准](docs/validation/2026-11-18-codex-compression-and-session.md)

## 开发与验证

```powershell
uv sync --locked --dev --extra observe --extra tui --extra python-protect --extra guard-probe --extra claude-proxy --extra native-build --extra claude-adapt
uv run --no-sync python -m pytest
uv run --no-sync python scripts/generate_schemas.py --check
uv run --no-sync python scripts/check_repository.py
uv run --no-sync python scripts/audit_release.py --working-tree
uv run --no-sync python scripts/audit_release.py
```

发布前先用 `--working-tree` 检查工作区，发现漏列的新增源码。选定待发布文件后，再运行不带参数的审计命令，它只读取 Git 暂存区中的清单和文件。两次审计的文件数不一致时，请核对新增模块是否已纳入暂存区。本机 MCP 配置和工作台辅助脚本不随项目发布。

基础版默认使用规则和指纹。可选的[无模型中文词法检测](docs/development/local-semantic-detection.md#无模型词法路线)需要单独登记和建索引，建议先观察，名称变更但金额相同的材料仍可能误报。原始审计和请求归档保留在本机，过期归档的物理删除需[单独安排维护](docs/development/desktop-archive-retention.md)。

[技术方案](docs/project-overview.md) · [内容识别文档](docs/content-recognition-dlp.md) · [开发计划](plan.md)
