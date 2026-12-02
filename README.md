# Transpect Trace

Windows 上的 Agent 数据防泄漏工具。常驻监视器统一管理 **Codex 桌面端** 和 **Claude Code CLI** 两个守护进程；客户端升级到新版本时，可在本机自动完成「静态重定位 → 编译专用 DLL → 零外发隔离自验 → 验证通过热切换」。受支持的出站请求在发送前完成内容检查与加密审计，当前轮次命中敏感策略时直接拒绝，后续正常对话可自动脱敏历史后继续。

## 快速启动

在 Windows x64 上安装 Git 和 [uv](https://docs.astral.sh/uv/getting-started/installation/)，拉取 `release` 分支后，在项目根目录的 PowerShell 或命令提示符运行：

```powershell
.\guard-service.bat
```

首次启动自动按 `uv.lock` 准备完整运行与编译环境（含 `--extra native-build --extra claude-adapt`）。若本机安装的 Claude Code CLI 或 Codex 桌面端版本尚无本地签章，后台守护会自动触发离线定位、编译与零外发隔离自验，全部通过后热切换生效。监视窗独立运行，关闭启动终端后仍可查看状态。Git Bash 可用 `./start.sh`。[监视、状态和主动停止](docs/development/unified-monitor.md)

| 操作 | Windows 命令 |
|---|---|
| 启动或连接到已有监视器（含自动适配） | `.\guard-service.bat` |
| 查看双客户端状态 | `.\guard-service.bat status` |
| 获取 JSON 状态 | `.\guard-service.bat status --json` |
| 打开只读监视窗 | `.\guard-service.bat watch` |
| 停止统一守护 | `.\guard-service.bat stop` |
| 手动触发 Claude Code 新版本自动适配 | `.venv\Scripts\python.exe scripts\claude_guard.py adapt` |
| 手动触发 Codex 桌面端新版本自动适配 | `.venv\Scripts\python.exe scripts\desktop_guard.py adapt` |

## 能力与覆盖边界

| 客户端或路径 | 当前实现与已验证范围 | 状态与边界 |
|---|---|---|
| **Claude Code CLI**（自动适配 + 双层出站收口） | 纯静态定位 BoringSSL `SSL_write` / `ERR_put_error` / `tls_seal_record` / `SSL_free`（失败时逐级回退 4 级定位）+ `ws2_32` WinSock 双层防线；覆盖 `claude.exe` 自身发出的加密与明文流量（HTTPS / HTTP/2 / WSS、明文 HTTP / WS / 原始 TCP、MCP 非模型接口 URL/正文、DNS QNAME 检测与 UDP/443 QUIC 阻断），10 项零外发自验全部通过后签发本地 pin 并热切换（实机已验 `2.1.317` / `2.1.325` / `2.1.331`） | 仅覆盖 `claude.exe` 进程内出站；外部工具子进程（如 `curl`/`git`）需配合 WFP 出口规则。未配齐 WFP 出口验收时如实显示 `HOOK_READY_LIMITED` |
| **Codex 桌面端**（自动适配 + Rust ABI 提取） | 支持多级自动重定位（Tier 0 重签名秒级派生 → Tier 1 静态锚点 + CFG 自动定位 4 个 Hook 及提取 5 个 64-bit Rust 枚举 ABI 标签）+ 14 阶段 HTTP/WSS 零外发自验 + 常驻热切换（实机已验至 `26.1120.5083.0` / `codex-cli 0.171.0-alpha.13.2`） | 预置历史配置位于 [版本配置](deploy/desktop-guard/)；新版本经本机自验后签发至 `%LOCALAPPDATA%\TranspectTrace\desktop-guard\pins\` |
| **Claude 显式代理路线（可选）** | `./start.sh claude proxy ...` 提供显式本地代理路由，可返回自定义 HTTP 策略拒绝文案 | 需按需额外同步 `--extra claude-proxy` |

启动成功说明监视器和守护器已运行；任何版本定位或自验未通过均保持 fail-closed，不会盲目注入。覆盖范围按实际验收的版本、协议和发出请求的进程计算。[Codex 实机验收记录](docs/validation/2026-11-18-codex-compression-and-session.md)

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
uv run --no-sync python scripts/audit_release.py
```

原始审计与请求归档留在本机。仓库收录源码、测试、版本配置和验收汇总。[技术方案](docs/project-overview.md) · [内容识别文档](docs/content-recognition-dlp.md) · [开发计划](plan.md)
