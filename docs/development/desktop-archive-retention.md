# 桌面 DLP 加密归档的七天清理

`EncryptedRequestArchive` 将模型请求、附件和工具命令快照以 AES-GCM 加密落盘，密钥由归档所属 Windows 账户的 DPAPI 保护。默认保留七天。认证后的创建时间满七天时，`read()` 立即拒绝读取，文件即使尚未清除也不能授权附件引用。未来时间同样拒绝。所有维护入口共用同一套预检和删除前复核逻辑。

## 管理员预览

在仓库根目录以归档所属账户运行。下列命令只读，两个范围分开处理。可以用 `--resident claude` 或 `--resident codex` 只看一端。

~~~powershell
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
.\.venv\Scripts\python.exe scripts\prune_desktop_dlp_archives.py --resident all --expected-sid $sid --max-bytes 1073741824 --min-free-bytes 2147483648
.\.venv\Scripts\python.exe scripts\prune_desktop_dlp_archives.py --root .\runs\desktop-current --expected-sid $sid
~~~

- 常驻范围只发现当前用户 LocalAppData 中 `TranspectTrace/{claude-guard,desktop-guard}/runs/YYYYMMDD-HHMMSS/archive`。未确认退出、状态缺失、比状态所指更新的运行目录，或存在未完成写入的目录，均跳过。跳过记录计入数量和字节，未认证其年龄。状态文件有重复字段、记录的启动时间晚于本机当前时间或起止时间矛盾时，维护会停止。状态格式错误、路径越界、链接、密钥缺失等也会停止维护。
- 仓库范围由 `--root` 选定，在仓库 `runs` 内递归查找 `encrypted-archive`。旧桥接实验目录没有常驻状态文件，维护应安排在对应实验停止后，存在未完成写入时会跳过。
- 报告只含计数、密文字节、最老闲置记录年龄、可清理字节、容量提示等汇总信息。空间告警不会提前删除。管理员确认范围、闲置状态与预览结果后，显式追加 `--prune` 才会执行。执行时重新预检全部目录，删除每条记录前再认证时间并复核活动状态、目录、密钥和记录身份。中途失败立即停止，已完成的删除计入报告，无法回滚。建议在专用账户下独占维护窗口，路径复核不能替代系统访问控制。

## 损坏告警与保留责任

不能通过认证或解码的记录计入 `invalid_records`，时间超前的记录计入 `future_records`。两类记录都原地保留，文件修改时间不作为删除依据。任一类告警会阻止本批次删除，预览报告 `status=blocked`，即使其他记录已经到期也会保留。程序返回码为 2。活动目录未做内容检查，不能将跳过解释为完整性通过。

归档管理员负责排查时钟、账户、密钥及存储完整性，按组织授权流程保留证据、隔离或恢复异常项，再次运行预览确认。维护程序不会自动搬移、修复、覆盖或按文件时间删除损坏项。状态缺失或长期跳过、超期积压及维护失败同样需要跟进。

## 旧部署迁移

- 旧桥接器启动和处理请求时只回收内存中的过期授权，不再执行磁盘清理。历史归档维护失败不阻断无关请求。当前归档写入或所引用的文件验证失败仍拒绝放行。
- 归档管理员负责安排物理清理。现有 `register_desktop_archive_prune.ps1` 任务默认只覆盖 `runs/desktop-current`。使用第二种旧桥接布局的部署还需单独预览并维护 `--root .\runs\desktop-backend-lab`。自选输出目录按实际归属配置。常驻范围需另行安排。本次变更未新增系统任务，也未扩大已有任务授权范围。
- 在仓库外自行保存的旧归档由所属账户在停写后显式维护。用 `EncryptedRequestArchive(directory, create=False)` 打开已有目录。`prune()` 默认只预览，原先依赖无参数删除的调用方须改为显式 `prune(dry_run=False)`。也可用 `plan_retention()` 获取计数。遇到完整性告警，`prune()` 抛出 `ArchiveIntegrityError`。
- 物理清理延迟受维护间隔、注销、关机、写入活动及失败重试影响。需要准点物理删除的环境须另行部署受监控的清理服务。同一 Windows 用户下的 Agent 和归档之间没有 DPAPI 账户隔离，生产部署仍须独立账户和经验证的权限边界。
