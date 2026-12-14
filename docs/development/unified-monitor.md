# 双客户端常驻监视入口

统一入口按各自的开关运行 Codex 桌面后端和 Claude Code CLI 的守护器，并打开独立的只读状态窗。状态窗不接管终端，不改变客户端主题，也不重写请求。

```powershell
.\guard-service.bat                          # 监视已启用的客户端
.\guard-service.bat start --claude-live-test  # 明示固定版实验接入
.\guard-service.bat status                   # 当前状态
.\guard-service.bat status --json            # 可机器读取的状态
.\guard-service.bat watch                    # 单独打开只读监视窗
.\guard-service.bat disable codex            # 只关闭 Codex，重启后仍保持关闭
.\guard-service.bat stop                     # 主动停止两个守护器
```

Windows 首次启动使用 uv 和仓库中的锁文件准备环境。已准备好的环境支持离线查询和停止。双击 `guard-service.bat` 也会执行默认启动，Git Bash 的 `./start.sh` 转交给同一个入口。

固定版实验模式只放宽 Claude 的模型路径验收要求，不跳过文件 SHA、入口字节与目标安装路径验证，不会将新版本自动视为支持。它显示 `HOOK_READY_LIMITED` 或具体失败状态，不能作为正式完整保护交付。已运行的独立守护器会被观察和接管恢复，不会因 hub 启动而重启；其启动环境保持原状。运行中的 hub 也不会因再次执行 start 改变模式。

窗口关闭按钮仅最小化。状态窗口退出后由 hub 重开，已启用的守护器异常退出后按 2–30 秒退避重启。已加载相同 DLL 的后端按现有租约机制重连。不同 DLL、版本不支持、验收失败保持可见告警，不自动关闭用户客户端。进程活着但心跳陈旧只告警，不强杀。

hub 自身异常退出后，独立监视窗检查其命名 mutex，并按先前明确的实验模式自动重启 hub。新 hub 接管仍存活的两守护器，不重复注入或启动服务。恢复入口同时核对观察到的 hub PID 和持久化停止意图；显式 stop 先写 `stop-request.json` 再发停止事件，因此不会被当成崩溃而反复重开。再次普通 start 才清除停止意图。这个恢复机制只针对当前登录会话，不安装每日自启；hub 与监视窗同时被结束或系统关机后仍需手动启动（或在完整验收后安装登录任务）。

## 状态含义

| 状态 | 含义 |
|---|---|
| `DISABLED` / `STOPPING` | 已手动关闭，或关闭后仍在等待守护器退出 |
| `STARTING` / `WATCHING` | 等待首份状态，或正在监视但没有范围内的目标进程 |
| `ADAPTING` | 检测到客户端新版本，正在后台执行静态重定位、编译专用 DLL 与零外发隔离自验 |
| `ATTACHING` | 已发现目标，尚未确认接管。此前发出的请求可能未受检查 |
| `HOOK_READY_LIMITED` | 守护器报告 Hook 就绪，但接入凭据或能力验收不完整，或处于实验模式 |
| `PROTECTED` | 每个当前目标均已接入，模型路径、工具出口及 Claude 的进程内双层检查均通过验收 |
| `ATTENTION` | 发现接入失败、不支持的版本、未知状态或相互矛盾的记录 |
| `STALE` / `OFFLINE` | 守护心跳超过 15 秒、时间无效或守护器未运行，不沿用旧的保护结论 |

客户端状态按进程 PID、创建时间、版本、文件 SHA-256 和接入时间核对。JSON 中的 `coverage.ready` 对应模型路径，`egress.ready` 对应外部工具出口，Claude 另有 `dual_layer.ready`。仅有旧版 `PROTECTED` 标签或单个成功标记无法证明完整防护。

- Claude 的 `claude-auto-adapt/3` 双层方案须通过全部 10 项隔离自验。兼容单层的 9 项和固定版的 17 项只能证明模型路径。双层方案也需单独验收外部工具出口。
- Codex 的 `desktop-auto-adapt/2` 须通过 HTTP 和 WSS 各 7 个阶段的隔离自验。当前缺少独立工具出口凭据，最高为 `HOOK_READY_LIMITED`。

旧版验收凭据需要重验。新版本定位或自验未通过时不会切换，尚未接管的进程仍可能直接发送。

## 兼容入口与自启

`./start.sh codex start|status|stop|build|install|uninstall`、`./start.sh claude hook ...` 与 `./start.sh claude proxy ...` 保留原路由。使用 `.\guard-service.bat disable <客户端>` 单独关闭守护，客户端名为 `codex` 或 `claude`。开关跨重启保留，恢复时需显式执行 `enable <客户端>`。单端守护的 `start` 和 `install` 均尊重关闭开关。

`./start.sh install` 仅在至少启用一个客户端、所有启用端当前均为 `PROTECTED` 时注册登录任务。已关闭端不参与验收，安装不会更改开关。单端守护安装自启也要求该端为 `PROTECTED`。实验模式、无目标、状态过期和有限防护均不能通过。使用 `./start.sh uninstall` 删除统一任务并停止 hub。

状态与诊断日志保存在 `%LOCALAPPDATA%\TranspectTrace\guard-hub`，原有两客户端的审计与归档目录保持不变。监视窗展示 PID、版本、接入时间、计数、状态和原因，不展示请求正文或认证头。

**边界：** 此统一入口解决监视、进程恢复和状态展示，不消除“发现进程 → 注入完成”之前的启动空窗，也不替代内核出口控制。主动 stop 仍使用现有受控停止语义，停止后不再提供门控保护；不能宣称停止后仍有零外发保证。

## 恢复验证

`python -m pytest tests/test_guard_hub.py tests/test_guard_hub_windows.py tests/test_claude_resident_service.py -q` 验证退避、历史状态失效、验收降级、实验模式不被隐式继承，以及真实 Windows 子进程退出恢复。Windows 集成测试使用每次随机命名的私有 mutex 和仅等待的测试进程，不加载 DLL、不操作运行中的 Codex/Claude 或其守护器。

监视窗可先用 `powershell.exe -NoProfile -STA -File scripts/guard_monitor.ps1 -ValidateOnly` 校验控件构造而不显示窗口。启动 hub 后，`guard-hub/state.json` 的 `monitor_pid` 对应独立 PowerShell 窗口；用 `Get-Process -Id <monitor_pid>` 查看 `MainWindowHandle` 与 `MainWindowTitle`。验证监视窗故障恢复时，仅在核对该 PID 的命令行为本仓库 `scripts/guard_monitor.ps1` 后结束这个窗口进程，约 3–5 秒后应出现新的 monitor_pid，并且两个服务的 supervisor_pid 不变。不要为了展示恢复而杀死正在承载真实会话的守护器；服务崩溃恢复用上述隔离测试完成。
