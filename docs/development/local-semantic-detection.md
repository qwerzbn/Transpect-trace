# 无模型基础版与可选本地语义检测

默认 `semantic_mode=off`。规则、PII/密钥检查、登记指纹、滑动窗口证据缓存和历史恢复独立运行，不加载向量模型，不要求安装 ML 依赖。

增强功能有两条路线，都需要显式登记文档。无模型路线用中文词法检索与事实核验，本地向量路线额外使用文本向量模型。两者都不能把主题相似直接视作泄密证明。当前评测语料完全虚构，不能替代企业真实语料的误报率和召回率验收。

## 可选向量路线的安装与模型准备

在项目虚拟环境安装可选 CPU 依赖。已有环境可使用以下增量安装命令（不移除原有 Hook 工具）：

```powershell
uv pip install --python .venv\Scripts\python.exe -e ".[semantic]"
.\.venv\Scripts\python.exe scripts\prepare_semantic_model.py --variant int8
```

发布时应按 `uv.lock` 固定依赖版本。开发基线同时准备 FP32：

```powershell
.\.venv\Scripts\python.exe scripts\prepare_semantic_model.py --variant fp32
```

模型默认位于 `%LOCALAPPDATA%\TranspectTrace\models\bge-small-zh-v1.5-{int8|fp32}`。准备脚本只下载固定 revision 的公开模型和 tokenizer，并验证文件摘要；运行期不自动联网下载。模型/分词器/配置的文件摘要绑定到索引模型版本，切换 FP32、INT8 或更换文件后必须重建对应索引。

CPU 路线不需要 CUDA、GPU 或专用显存。ONNX 默认 2 个计算线程，关闭空闲自旋；实际资源占用取决于索引、请求长度和并发。INT8 需要与 FP32 比较效果，不能仅凭文件小就认定检测效果不变。

## 显式登记及构建索引

登记目录中放置 `semantic-registry.json` 与授权文档，例如：

```json
{
  "schema": "transpect.protect.semantic-registry/1.0",
  "documents": [{
    "doc_id": "internal-plan",
    "version": "1",
    "sensitivity": "CONFIDENTIAL",
    "scope": ["claude_outbound"],
    "path": "docs/internal-plan.txt"
  }]
}
```

### 无模型词法路线

使用包含 FTS5 的 SQLite 即可，不需要安装模型、分词器、NumPy 或 GPU 驱动。先准备上面的登记目录。建议给不同后端使用独立索引目录，以免构建时更新对方的当前快照指针。索引中包含词项、标识和关系特征，必须按原文权限保护。

```powershell
$registryDir = 'D:\your-authorized-registry'
$lexicalDir = Join-Path $env:LOCALAPPDATA 'TranspectTrace\lexical-index'
.\.venv\Scripts\ttrace.exe protect semantic-index build --backend lexical --registry-dir $registryDir --index-dir $lexicalDir
.\.venv\Scripts\ttrace.exe protect semantic-index verify --index-dir $lexicalDir
```

词法快照使用 `backend=lexical`、`model_id=lexical-zh` 和零维空向量字段。这里的标识用于校验算法版本。构建时不能传入 `--model-dir` 或 `--model-id`。配置和快照身份不一致时会报错。更换后端须重新构建相应索引。

每次审核固定一个快照，按分块提取中文主体、指标、时间、数值和计量单位。价格会区分计价单位，分支或商品的局部特征绑定到所属主体。缺少可核对的关系时，基础规则与登记指纹仍照常检查。存在事实时，先检索规范化关系摘要，再用汉字双字词和英文数字词补充候选。默认核验最多六个候选块。BM25 排名仅用来选候选，余弦和混合分数为 `null`。只有具备相容事实、敏感级别和生效范围的证据，才会参与统一阻断决策。长距离指代、模糊数量、省略归属或陌生简称仍可能漏检。

### 本地向量路线

按实际路径替换变量后构建。索引额外包含向量，应放在受控目录。

```powershell
$modelDir = Join-Path $env:LOCALAPPDATA 'TranspectTrace\models\bge-small-zh-v1.5-int8'
$registryDir = 'D:\your-authorized-registry'
$indexDir = Join-Path $env:LOCALAPPDATA 'TranspectTrace\semantic-index'
.\.venv\Scripts\ttrace.exe protect semantic-index build --registry-dir $registryDir --index-dir $indexDir --model-dir $modelDir
.\.venv\Scripts\ttrace.exe protect semantic-index verify --index-dir $indexDir
```

v2 索引修复了分块覆盖和旧快照验证，v1 索引需要重建。强制模式按请求固定快照，整包和条目缓存绑定快照、模型、范围和阈值。更换强制索引后，旧的放行结论和历史拒绝凭据都不能授权新请求。

## 基础版、观察模式与强制模式

以下仅设置当前 PowerShell 会话及之后启动的子进程，**不会启动 CC、守护或真实对话，也不会修改用户级环境变量**。已经运行的守护需要由操作者另行重启才会读取新环境。

基础版：

```powershell
$env:TRANSPECT_CLAUDE_SEMANTIC_MODE = 'off'
```

无模型词法增强可先在单独的 PowerShell 会话使用观察模式。该后端要求模型目录为空。

```powershell
$env:TRANSPECT_CLAUDE_SEMANTIC_MODEL_DIR = ''
$env:TRANSPECT_CLAUDE_SEMANTIC_INDEX_DIR = $lexicalDir
$env:TRANSPECT_CLAUDE_SEMANTIC_BACKEND = 'lexical'
$env:TRANSPECT_CLAUDE_SEMANTIC_MODE = 'observe'
```

向量增强的观察模式使用另一组设置。

```powershell
$env:TRANSPECT_CLAUDE_SEMANTIC_MODEL_DIR = $modelDir
$env:TRANSPECT_CLAUDE_SEMANTIC_INDEX_DIR = $indexDir
$env:TRANSPECT_CLAUDE_SEMANTIC_BACKEND = 'onnxruntime'
$env:TRANSPECT_CLAUDE_SEMANTIC_MODE = 'observe'
```

原有规则继续在发送前阻断。语义观察任务进入有界后台队列。后台线程处理任务时读取当前索引，实际使用的快照编号随结果写入该次运行目录下的 `semantic-observe.jsonl`。观察索引和观察阈值不参与强制决策缓存。观察队列已满、提交出错或运行中索引不可读时，基础规则和历史恢复继续工作。缓存命中的内容可能跳过观察，队列满或输入超出内存预算也可能丢弃任务。观察模式不能承诺逐条语义检查。后台计算仍共享 CPU 资源，需要测并发负载。

### 观察覆盖与事实核验

原生请求的采集记录以随机 `observation_id` 关联一次请求，条目记录另有从零开始的 `item_index`。后台观察日志用同一对标识关联实际读取的 `snapshot_id`。请求的 `items_total` 按解析位置计数，`semantic_queued`、`semantic_dropped`、`semantic_reused`、`semantic_not_submitted` 分别表示入队、丢弃、复用基础检测、其余未提交位置。重复整包单列为 `semantic_reused_request`。未提交位置包括不适用文本检测的对象。缓存复用不计为一次新语义核验。

`SemanticRuntime.observation_stats` 对实际提交给运行时的任务统计 attempted、queued、dropped、pending、completed、timeouts 和 errors。completed 仅含全部块核验完成的任务，sink_errors 单列观察日志写入故障。提交完成率使用 completed / attempted，包含被丢弃的尝试。计算请求覆盖率时，还要结合提交前复用和跳过的条目，并单独核对日志损失。识别率需要有真值标签的独立样本，不能从完成率推算。

向量路线按 16 个块一批进行嵌入、检索和事实复核。无模型词法路线在一次文本检查内共用只读连接，不执行嵌入。完全相同的块在请求内只核验一次，覆盖计数保留原始位置数。超时或出错时只保留进度，丢弃部分命中。观察结果不参与放行。显式强制时，任一必检块未完成均拒绝本次请求。

第 3 版事实特征在原有显式别名、日期和金额单位归一的基础上增加中文业务关系。SQLite 索引仍为 v2。含旧版事实特征的快照可以读取和观察，强制模式要求重建。增量构建会重新提取旧格式文档的全部特征，现有快照保持原样。索引中的摘要与词项仍须按源文档的访问权限保护。

### 故障重试和历史恢复

强制检测失败时返回 `INSPECTION_FAILED`，超时返回 `DECISION_DEADLINE_EXCEEDED`，不可检查的文本或附件另有原因码。当前请求拒绝放行，不把未完成的检测作为后续自动脱敏依据。恢复后重新提交原请求会再次检查。外层管道已撤销的授权保留独立的短期同包拒绝，防止重复回调重新取得放行。

历史拒绝凭据只在检查、拒绝和必要审计完成后写入，独立于条目检测缓存。它按会话、强制策略、位置和内容绑定，Codex 还要求有效的线程与轮次。单独的 `REVIEW` 不授予自动删改权限。Claude 中指向已拒绝工具输出的受保护路径须能通过唯一调用编号与该输出配对。后续正常请求的脱敏副本仍须通过整包与逐项复查，任一复查失败都不得发送副本。

只有业务语料验证达标后才考虑有限强制模式：

```powershell
$env:TRANSPECT_CLAUDE_SEMANTIC_MODE = 'enforce'
$env:TRANSPECT_CLAUDE_SEMANTIC_ENFORCED_SCOPES = '["claude_outbound"]'
# 可选：使用只在独立调参集上校准的阈值 JSON。
$env:TRANSPECT_CLAUDE_SEMANTIC_THRESHOLDS_FILE = 'D:\your-calibrated-thresholds.json'
```

强制模式要求有效本地模型、索引和非空范围；缺配置会明确报错。语义检查与规则共用请求绝对截止时间，未完成/损坏/版本不符保持拒绝。ONNX 使用运行取消请求并复核完成时间；取消不能保证抢占每个底层算子的执行，因此不能承诺任意长文本都在 2 秒内完成。

## 离线验证与客户端验收边界

`scripts/validate_semantic_cpu.py` 使用仓库的虚构语料，文档级隔离 tune/eval，输出正确文档召回、误报、p50/p95/p99、冷启动、进程内存和长文本超时。它不会调用 Claude/Codex、模型 API 或真实对话。

```powershell
.\.venv\Scripts\python.exe scripts\validate_semantic_cpu.py --model-dir $modelDir --work-dir build\semantic-cpu-evaluation\int8 --output build\semantic-cpu-evaluation\int8.json
```

修改防护源码会使旧 Claude Pin 的源码绑定失效。离线单测和模型评测不能替代原生 Hook 的版本自验，也不得通过改写旧 Pin 来伪造验收。真实客户端自验/启动和手动对话由操作者进行；本次开发不启动 CC、不启用 Codex 防护、不自动切换用户环境为语义强制模式。

操作者准备恢复实际防护时，可先以基础模式重新取得源码绑定自验：

```powershell
$env:TRANSPECT_CLAUDE_SEMANTIC_MODE = 'off'
.\.venv\Scripts\python.exe scripts\claude_guard.py adapt --force --no-download --no-dynamic
```

该命令会启动隔离的 Claude 自验进程；本次开发没有执行它。只有自验成功后，再在同一个终端选择上面的基础/观察配置，并由操作者启动守护：

```powershell
.\guard-service.bat enable claude
```

核对守护的新鲜状态和有效 Pin 后，再手动启动 CC。保持 Codex 的手动关闭标记；这里没有启用 Codex 的命令。

## 2026-12-12 本机离线结果

环境：Intel Core 5 320 / 6逻辑核 / 约15.6 GiB RAM；CPUExecutionProvider，2个计算线程；Python 3.12.10、ONNX Runtime 1.32.0、NumPy 2.5.5、tokenizers 0.22.2。每个模型在独立进程运行，操作系统文件缓存未清空。

| 指标 | FP32 | INT8 |
|---|---:|---:|
| ONNX 权重文件 | 94,851,877 bytes | 23,903,394 bytes |
| 模型加载、文件身份校验及预热 | 721 ms | 449 ms |
| 首次短文本语义检查 P50 / P95 | 20.0 / 30.4 ms | 12.3 / 16.4 ms |
| 模型加载后进程 RSS | 175.0 MiB | 107.7 MiB |
| 包含长文本压力场景的进程峰值 RSS | 384.4 MiB | 486.2 MiB |

以上是仅10个文档块索引下的独立语义模块结果，不包括完整客户端/IPC/归档耗时。INT8 更小、更快，但这次压力场景峰值内存并没有更低，不能用模型文件大小推断所有运行期资源。

60个虚构用例中，24个用于独立调参、36个用于评测。三组预设阈值只按调参集选择，最终仍选择默认值。两种模型的评测结果相同：18个正例中7个得到正确文档的强判定（38.9%），其中原文6/6、改写1/6、摘要0/6；18个负例中0个强判定误报。小样本的0误报不是生产零误报证明，数字/实体交换负例检验的是事实归属，真实保密政策也可能要求阻断其中的复用文字。

50 KiB和256 KiB首次长文本在1.5秒语义子预算下均超时，分块数量分别70和359；未完成会作为强制模式拒绝依据，观察模式不会等其完成。当前证据不支持大文本同步语义防护的性能承诺。

相关离线回归441项通过（0失败/0跳过）。真实INT8的本地管道冒烟检查确认：off不加载模型、observe仅后台记元数据、enforce阻断登记原文；三种模式原有密钥规则均继续阻断，后续正常对话的历史脱敏恢复通过。没有启动客户端或真实对话。

完整工件位于 `build/semantic-cpu-evaluation/`：`summary.json`、`fp32-final.json`、`int8-final.json`、`gate-smoke.json`、`regression.xml`。报告绑定模型、源码、脚本和语料摘要。

## 2026 年 12 月 14 日新增留出集

基础版仍默认关闭语义功能。增强版建议仅用于离线评估或经配置的后台观察。本次未调整默认阈值。下面的命令要求本地已有模型，在临时索引中构建虚构登记，分别用新 Python 进程评估基础版、词法候选、混合候选。两种增强配置都用相同的 CPU 向量相似度和事实复核，以分离增加向量召回的作用。

```powershell
$modelDir = Join-Path $env:LOCALAPPDATA 'TranspectTrace\models\bge-small-zh-v1.5-int8'
.\.venv\Scripts\python.exe -B -X utf8 scripts\eval_stage5_holdout.py --model-dir $modelDir --output build\stage5-offline\holdout.json
```

独立新编的 10 组中文材料共 70 条，三组均完成全部样本，均只正确识别 10 份原文，漏掉 10 份改写和 10 份摘要，40 个反例中误拒绝 0 个。每组正确文档识别率为 10/30。词法和混合检索都把全部 20 条改写及摘要对应的正确文档送入核验，均被归为仅相似。原文中的自然名称、中文数量和自定义业务单位未能形成可验证的主体和指标关系。

此次没有证据支持默认强制启用。样本数和领域有限，零误报不能外推到实际对话。该批样本已用于诊断，后续迭代需要另行冻结新材料进行盲测。

## 中文业务事实增强与独立复测

[数量解析](../../src/transpect_trace/protect/zh_quantity.py)将带单位的数值转换成精确、可比较的数量，保留原文位置，区分金额、人数、人次、百分比、百分点和计量维度。部分复合表达支持元角分、小时分钟、成数和半单位。对于范围、近似、否定或有歧义的简写，应保守跳过。

[业务实体关联](../../src/transpect_trace/protect/zh_business.py)把材料背景、局部收发方和指标分开。按分句提取主体与数值，只有主体数、数值数及计量单位满足条件时才对应处理“分别”结构。主体冲突、属性不符或无法可靠配对时，语义相似度本身不足以触发强判定。登记块只增加定长摘要组成的特征，可能的查询名称片段只在查询时生成。

在本地已有 CPU 模型时，可离线复跑两套独立编写的中文语料。脚本使用临时登记与索引，输出样本 ID、分类、证据标记和时间，不包含查询正文。两个新套件的文档 ID 带套件前缀，输入依照原文件摘要校验，所有文本跨套件检查重复。

```powershell
$modelDir = Join-Path $env:LOCALAPPDATA 'TranspectTrace\models\bge-small-zh-v1.5-int8'
.\.venv\Scripts\python.exe -B -X utf8 scripts\eval_stage5_holdout.py --suite zh --model-dir $modelDir --output build\zh-offline\recheck-zh.json
.\.venv\Scripts\python.exe -B -X utf8 scripts\eval_stage5_holdout.py --suite external --model-dir $modelDir --output build\zh-offline\recheck-external.json
```

第一套 `zh` 共 112 条。首次增强识别 18/48，分析后用于开发，最终回放识别 43/48。第二套 `external` 在独立冻结后评估，126 条全部完成，原版本混合检索识别 18/54，当前版识别 32/54，含 10 条改写及 4 条摘要，72 个反例未误拒绝。词法候选和混合候选经同一模型复核的命中集合相同。当前证据支持继续观察，短摘要、跨句主体、省略、重复指标与复合单位仍有漏检。两套样本后续均属于回归材料。

基础版保持 `semantic_mode=off`。不要直接用旧快照切换到强制模式。若后续调整检测策略，应另行建立独立验收集，并与现有规则、相同模型、相同阈值和相同时间预算比较。

## 无模型词法评测

运行下面的命令会分别启动基础版与无模型增强版的离线评估进程，只读取合成样本，在临时目录建立索引。评估进程禁止加载模型库，记录两组的导入状态、进程内存和时延。命令不会启动客户端或设置防护。

```powershell
.\.venv\Scripts\python.exe -B -X utf8 scripts\eval_stage5_holdout.py --model-free --suite general --output build\lexical-eval\general.json
```

每组样本包含一篇登记原文、改写、摘要、同主题无关内容、数值变化、主体变化和事实错配。只有检查完成、命中正确文档且策略拒绝，才记为正例检出。反例只要触发拒绝就计误拦。检查故障和超时另列，出现未完成时脚本以非零状态退出。

`lexical`、`validation`、`acceptance`、`general` 是依次独立编写的四套材料，均按 6 组单主体、8 组双主体和 6 组多主体排列。脚本按 LF 校验摘要，同时检查角色之间、各套材料之间是否复用文本。每套只在首次用于对应冻结版本时称为盲测，后续复跑均属于回归。早期的 `stage5`、`zh`、`external` 也可用于回归。旧脚本中的 `lexical_candidates` 使用了模型余弦复核，评估无模型能力时请使用 `--model-free`。
