# Unknown-File Threat Agent

面向 Linux 未知文件告警的 AI 安全研判系统：把规范化安全活动、实体关系和受控原始记录
交给受边界约束的调查工具，由模型完成证据门控研判与处置建议；案件图负责生命周期、
审批中断与 Checkpoint 回溯，运行工作台提供使用面（建案、运行视图、审批台、报告审阅）
与调测面（三栏轨迹、时间旅行、知识面板）。

核心原则：**证据接地**（结论引用调查查询返回的证据）、**开放调查**（数据层不按案件
主机、时间窗或租户限制调查范围）、**环境适配**（数据服务可本地运行，模型服务按环境配置）。

## 能力总览

| 能力 | 说明 |
|---|---|
| 证据化研判 | create_agent + middleware 正式循环：取证 → 证据门 → 报告接地校验 → 兜底降级 |
| 处置建议 | 独立建议图：动作分级、审批等级、missing_context 与 residual_risk |
| 运行工作台 | 案件列表、SSE 实时运行视图、内联审批卡、知识命中面板、Checkpoint 重放 |
| 实体数据层 | 集中保存演示实体、关系、活动、告警和资产资料，供场景详情与调查工具查询 |
| 知识能力 | 供应方无关 RAG 端口；内置 MITRE ATT&CK v19.2 全量 697 条，自己的知识写在 `corpora/knowledge`（离线词法检索） |
| 可观测 | Langfuse 旁路 sink（缺包自动降级，不阻断业务） |
| 评测内核 | `agent_eval`：Case/RunRecord/多维 Score 契约、并发 Runner、pass^k 聚合（业务适配器待接） |

## 安装与验证

要求 Python 3.10+，使用 uv 管理锁定依赖。

~~~powershell
uv sync --extra dev --locked
uv run pytest -q
~~~

## 配置

在项目根目录 `.env` 中配置模型服务（只写与默认值的差异，完整键见 `.env.example`）：

~~~text
THREAT_AGENT_API_KEY=<key>
THREAT_AGENT_API_BASE=<OpenAI 兼容端点或 Anthropic Messages 端点>
THREAT_AGENT_MODEL_PROVIDER=openai | anthropic
MODEL_NAME=<model>
~~~

### 换模型

1. 改 `.env` 里的 `MODEL_NAME`，端点变了再改 `THREAT_AGENT_API_BASE` 和 `THREAT_AGENT_MODEL_PROVIDER`。
   如果写了 `JUDGMENT_MODEL_NAME`、`RESPONSE_MODEL_NAME`，它们优先，也要一起改。
2. 核对 `MODEL_CONTEXT_WINDOW_TOKENS`（上下文窗口）和 `JUDGMENT_MODEL_MAX_TOKENS`（单次最多输出）不超过新模型的上限。
3. 运行 `uv run threat-agent-demo --check-model`，确认新模型会调工具、能按格式输出。写错名字的配置也会在这里列出来。
4. 跑一次评测，用 `--against` 和换之前的成绩比：`uv run python -m threat_agent.bootstrap.eval_cli --name new-model --against <换之前的名字>`。

### 改判断标准或调查技能

- **怎么定等级**只写在一处：[report_review.py](src/threat_agent/judgment/application/report_review.py) 里的 `VERDICT_STANDARD`。
  写报告、复核结论和笔试都用它，改这一处就够。
- **怎么查**写在 [investigation_skills](investigation_skills) 下各个 `SKILL.md`。不要在技能里写“满足什么就算恶意”，测试会拦下来。
- 改完跑一次评测，用 `--against` 和改之前的成绩比。

## ATT&CK 知识语料

自己的研判经验、字段说明、处置规定写在 [corpora/knowledge](corpora/knowledge/README.md)，加一条不用改代码。

ATT&CK 手法由离线构建的语料提供（仓库已内置 `corpora/attack_technique.jsonl`，v19.2 全量 697 条，含中文摘要与关键词，
运行时零网络零模型调用）。数据更新或重建：

~~~powershell
uv run python scripts/build_attack_corpus.py            # 全量构建（LLM 中文化，缓存幂等）
uv run python scripts/build_attack_corpus.py --limit 20 # 冒烟构建
uv run python scripts/build_attack_corpus.py --refresh-llm  # 忽略缓存整表重新生成
~~~

MITRE ATT&CK 数据遵循 CC BY 4.0；语料逐条保留 attack.mitre.org 官方链接作为署名。

## 启动运行工作台

~~~powershell
uv run threat-agent-demo --serve        # 入口名沿用历史，页面即工作台
# 或 python -m threat_agent.bootstrap.demo --serve
~~~

浏览器访问 `http://127.0.0.1:8000/workbench`：事件接入（参考数据集/手工告警）→
运行视图（实时轨迹与终态自动刷新）→ 内联审批 → 报告审阅（证据引用可回溯到原始记录）。
知识面板展示每次咨询的入口、状态与命中条目（T-ID + 标题）。

运行页的“运行轨迹 JSON”可供 Agent 或脚本只读复盘。用 `GET /api/runs/{run_id}/trace` 获取调用索引、规划配置、Skill 内容指纹、停止原因与采集缺口。用返回的 `event_detail_template` 和事件序号读取单条已脱敏的模型输入、输出、工具参数或结果。运行中的索引可重新获取。旧记录或截断正文只能按当时的采集内容回放。

研判依据是本次执行的进程、会话、数据访问和可核实结果。资产白名单、信誉和软件包归属不能用于认定良恶。软件安装、升级及卸载等实际变更仍可用于重建时间线。

从工作台的“场景数据集”查看活动、选择告警并发起调查。内置场景详情保留告警附近的实体关联。

### 调查梳理：这次调查哪一步走偏了

调查结束后，运行页的“调查梳理”标签页会标出每一步查了什么、漏了什么、被哪个条件挡掉、哪里报错或重复查、
报告哪句话被审核退回、哪一步最慢。这些由程序算出，不用模型。其他标签页不受影响。

- **怎么知道漏了**：调查结束后，程序用同一个数据接口，按同一台主机、同一时间段、不加其他条件再查一遍，
  和模型看到的记录比对。外部数据源同样适用。每次多查九类活动，每类最多 1000 条、总共约一分钟；
  不推迟出结果，查失败也不影响调查。对照数据随运行记录保存。
- **想知道为什么、该改哪里**：点“让模型梳理”。它会讲清从哪一步开始走偏、后面怎样受影响、该改工具、
  调查技能、知识库还是数据。只由人触发，用 `REVIEW_MODEL_NAME` 指定更强的模型，不填则沿用调查模型。
- 模型引用的步骤、记录和原话都由程序核对，对不上会退回重写；因果判断仍要人确认，重复梳理时说法可能不同。
  结果保存在 `outputs/trajectory-review/`。
- 评测页的每次调查也能这样看，用来确认改完有没有变好。

### 知识缺口：知识库该往哪补

研发阶段用。每次调查结束后，系统自动看一遍：哪一步的判断是因为知识没准备好，该补哪类知识、要讲清哪些问题、
调查中看到什么时就该给。运行页“调查梳理”里看这一次，知识库页“该补什么”看所有调查合起来的结果。

- **自动执行的条件**：用 `REVIEW_MODEL_NAME` 单独配了更强的模型。没有配（例如生产环境）就不自动跑，只能手动点。
- **只说该补哪类知识，不问案件答案**：建议里写进本案的文件名、路径或地址，程序会退回重写；引用的原话也由程序核对。
  要点只列问题、不写答案，内容要由人确认后再写进知识库。
- **五类**：相似行为怎么区分、什么算证据够了、数据是什么意思、本单位的做法、攻击手法。
- **同一个缺口会归到一起**，在不止一个案件里出现的排在最前面，只出现过一次的先收起来观察。归并由模型判断，偶尔会并错。补完点“已经补上了”；之后的调查再出现，会重新标出来，说明补得不管用。
- **现有知识管不管用**：统计每条知识给过几次、帮上忙几次、不相关几次、帮倒忙几次。
- 用已有评测批量看：`python -m threat_agent.bootstrap.knowledge_advice <评测名称>`，看过的会跳过。
- 结果保存在 `outputs/knowledge-advice/`。

[WSL 报表仿真](attack_lab/wsl_reports/README.md)支持核对导出任务、原始记录和对应的调查历史。
调查模型可通过 `search_entities`、`explore_entity` 和活动查询工具读取同一数据层。同名来源作为待核实线索，
不会自动合并；资产资料若没有来源时间，不会虚构时间。内置案例为合成数据。

默认的数据文件为 `outputs/alert-activities.sqlite`，可用
`WORKBENCH_ALERT_ACTIVITY_STORE_PATH` 指定。该配置名沿用历史用途，现在保存实体、活动和告警；
案件与运行信息仍分别使用其配置的存储文件。

### 黄区数据接入和业务工具

默认使用本地演练。通过 `SECAGENT_DATA_PROVIDER` 选择已安装的数据适配包，场景列表、活动概览、自动接入和调查读取同一个来源。`SECAGENT_TOOL_PACKS` 可独立启用业务工具。外部连接、表映射和业务实现留在黄区仓库。

参见[接入、自检和升级步骤](docs/provider-v1.md)与[可独立安装的合成示例](examples/standalone_provider)。

### 导入 Linux 靶场采集包

已有 `collect.sh` 采集包可导入同一数据层：

~~~powershell
uv run python attack_lab/import_entity_capture.py --bundle "采集包目录" --store outputs/alert-activities.sqlite --case-id "剧本标识" --host-id "采集主机标签"
~~~

导入使用采集窗口内可关联的进程、文件、auditd 连接调用和 TCP 快照，保留对应 auditd 原文或 `ss` 快照。主机标签由导入者指定；
首次观察到进程的时间不等同于真实启动时间，`ss` 轮询次数也不等同于连接次数。调查工具可查询共享数据层中的活动与原始记录。

### 采集服务器连接快照

对已在 OpsCopilot 中配置的服务器，可以按端口只读采集一组两端可对应的 TCP 连接及相关进程：

~~~powershell
uv run python attack_lab/capture_live_server.py --opscopilot "opscopilot.exe 路径" --sessions "sessions.json 路径" --server "会话主机 IP" --port 3306 --output outputs/server-captures/snapshot.json --store outputs/alert-activities.sqlite
~~~

采集保存匹配连接两端的原始行、进程列表中相关的行和程序路径，不采集完整命令行或数据库内容。
快照只能证明采集时观察到的状态；进程启动和连接建立的时间不能由它推断。

## 通用题：换了数据源也能考

`evalset/` 里有 20 组 47 题，只写“机器上发生了什么”，不出现日志格式、表名和工具名。
怎么用、内网怎么接、怎么加题，见 [evalset/README.md](evalset/README.md)。

~~~bash
python -m threat_agent.bootstrap.eval_cli --paper --name paper-1   # 笔试：考判断力，约 1 分钟
python -m threat_agent.bootstrap.eval_cli --name live-1           # 上机：考完整流程
~~~

考完会说和上次比变好还是变差。结果在工作台“评测”页看，也在 `outputs/eval/<名称>/report.md`。

## 评测内核

`src/threat_agent/agent_eval/` 是可独立抽包的评测调度内核（与业务解耦，架构测试锁定）：

~~~python
from threat_agent.agent_eval import Runner, RunnerConfig, ScoreRunner, summarize

results = Runner(task, output_dir=Path("outputs/eval"), config=RunnerConfig(workers=4, epochs=3)).run_suite(cases)
report = summarize([r.record for r in results], cases_by_id, scores)
~~~

内核支持断点续跑、`fresh` 重采样、RPM/TPM 双维限流和单案失败隔离。
业务案例由 `bootstrap/eval_tasks.py` 组装，五个评分器在 `bootstrap/eval_scorers.py`。运行 `uv run python -m threat_agent.bootstrap.eval_cli --help` 查看演示套件、验证套件和离线重评分选项。

## 代码结构

~~~text
src/threat_agent/
├── bootstrap/          配置、依赖组装、工作台装配与 CLI
├── contracts/          跨模块稳定契约
├── case_management/    案件生命周期、运行服务、审批与 Checkpoint
├── data_foundation/    调查数据 Port 与本地 Adapter
├── judgment/           调查工具、报告接地与研判领域模型
├── agent_middleware/   可独立抽包的边界、预算与上下文治理中间件
├── agent_eval/         可独立抽包的评测调度内核（Feature 16）
├── evalset/            通用题的读取、转成文字和打分，不依赖其他模块
├── response_advisory/  独立的处置建议图
├── knowledge/          供应方无关 RAG 端口：ATT&CK 语料 / 自己补的知识文件 / 不用知识库 / 路由组合器
├── observability/      Langfuse 旁路 sink
├── presentation/       API、只读投影与运行工作台页面
└── shared/             无业务语义的基础类型
~~~

## 当前边界

- 单机单租户：无认证、RBAC 与真实租户解析，不要暴露给不受控调用方；
- 内置演示数据为版本化合成数据；工作台调查不按 L0–L3 档位限制数据；
- `telemetry_field_manual` 等知识源仍为参考占位，真实告警字典未接入；
- [历史评测基线](.sdd/features/16-agent-eval-framework/baseline-2026-09-30.md)只覆盖当时的样本和配置，生产数据需要单独验证。
- 告警调查支持列出检查点和恢复运行，尚未提供检查点状态摘要。

## 文档

- [软件架构与 Feature 索引](.sdd/README.md)
- [整体软件架构](.sdd/softwareArchitecture.md)
- [Feature 17 运行工作台](.sdd/features/17-runtime-workbench/README.md)
- [Feature 18 ATT&CK 真实语料](.sdd/features/18-attack-knowledge-corpus/README.md)
- [Feature 16 评测框架](.sdd/features/16-agent-eval-framework/README.md)
- [Feature 15 agent_middleware](.sdd/features/15-agent-middleware-foundation/README.md)
- [运行时 Linux 调查 Skill](investigation_skills/linux-unknown-file/SKILL.md)
