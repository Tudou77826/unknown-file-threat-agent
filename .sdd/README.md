# Software Design Documentation

从这里查看总体架构、各模块的职责和验收依据。黄区开发者可先读[数据源和调查工具接入指南](../docs/provider-v1.md)。

## 阅读顺序

1. [softwareArchitecture.md](softwareArchitecture.md)：系统边界、总体架构、关键数据流和演进方向。
2. 对应 Feature 的 `README.md`：Feature 范围、状态和详细文档入口。
3. [shared/system-contracts.md](shared/system-contracts.md)：跨 Feature 数据交换关系。
4. [shared/architecture-decisions.md](shared/architecture-decisions.md)：已经接受的关键架构决策。

## Feature

| 序号 | Feature | 责任 | 当前状态 |
|---:|---|---|---|
| 01 | [data-foundation](features/01-data-foundation/README.md) | 安全数据接入、规范化、存储、查询、Coverage 和数据访问控制 | 已有查询端口与本地适配器；生产数据源待接入 |
| 02 | [judgment-engine](features/02-judgment-engine/README.md) | 正式调查、工具调用与报告生成 | 由 create_agent 和中间件执行 |
| 03 | [response-advisory](features/03-response-advisory/README.md) | 独立的 LLM 处置建议循环和结构化处置方案 | LangGraph 处置建议子图已实现 |
| 04 | [rag-knowledge](features/04-rag-knowledge/README.md) | 调查知识、组织策略和历史案件检索 | 已接入参考语料和 ATT&CK，组织知识待接入 |
| 05 | [case-governance](features/05-case-governance/README.md) | 案件生命周期、身份、审批、审计和执行边界 | 父图、Checkpoint 与审批中断已实现；执行集成待建设 |
| 06 | [platform-architecture-migration](features/06-platform-architecture-migration/README.md) | 模块职责、装配与依赖约束 | 已完成 |
| 07 | [data-driven-investigation-quality-demo](features/07-data-driven-investigation-quality-demo/README.md) | 用受控数据 Profile 展示数据源对研判与处置质量的决定性影响，并统一外置运行配置 | 已实现并通过 8 条 Profile 路径验收 |
| 08 | [investigation-platform-foundation](features/08-investigation-platform-foundation/README.md) | 安全活动模型、正式调查报告、持久化运行审计和最小调查运行接口 | 已完成首版架构收敛；容量实测后置为独立需求 |
| 09 | [evidence-gated-judgment](features/09-evidence-gated-judgment/README.md) | 校验结论引用的证据是否达到确认门槛 | 已实现 |
| 11 | [multi-tool-execution](features/11-multi-tool-execution/README.md) | 单轮多个工具调用及调用 ID 对应 | 已实现 |
| 12 | [context-management](features/12-context-management/README.md) | 消息精简、归档、召回与摘要 | 已实现 |
| 13 | [调查边界](features/13-single-host-investigation-boundary/README.md) | 告警起点、运行身份与证据引用校验 | 已实现，允许跨主机查询 |
| 14 | [evidence-grounded-report-repair](features/14-evidence-grounded-report-repair/README.md) | 引用失效时基于授权证据重新研判，阻止无证据结论通过修复发布 | 已实施；单元与架构测试通过，C2 双数据集真实 LLM 回归通过 |
| 15 | [agent-middleware-foundation](features/15-agent-middleware-foundation/README.md) | 将边界、预算和上下文治理收敛到框架 middleware，并固定正式研判运行时 | 已实施；Demo 与调查 API 仅保留 create_agent + middleware 路径 |
| 16 | [agent-eval-framework](features/16-agent-eval-framework/README.md) | 案例调度、业务适配、离线评分和基线报告 | 已实现，基线见模块文档 |
| 17 | [runtime-workbench](features/17-runtime-workbench/README.md) | 场景、调查、审批、调试和评测展示 | 已实现，告警运行的检查点状态摘要待补 |
| 18 | [attack-knowledge-corpus](features/18-attack-knowledge-corpus/README.md) | ATT&CK 文件语料与词法检索 | 已实现 |
| 19 | [security-capability-continuous-validation](features/19-security-capability-continuous-validation/README.md) | 采集、回放和评测验证 | 已有阶段验收记录，真实规则侧验证待对接 |
| 20 | [situational-awareness-data-adapter](features/20-situational-awareness-data-adapter/README.md) | 态势感知查询接口、告警接入与适配包加载 | v1 插件接口已实现，生产源需在黄区适配 |

## 文档规则

- `softwareArchitecture.md` 只描述系统级结构和 Feature 关系，不重复 Feature 内部设计。
- 每个 Feature 自主管理需求、设计、模型、策略和验收文档。
- 跨 Feature 的术语、契约和非功能要求放在 `shared/`。
- 现行事实以代码、Cases 和 Tests 为最终依据；文档与实现冲突时必须修正文档或明确标注目标设计。
- 设计文档不得混入 Session 指令、试错记录和临时环境信息。
- 已下线的方案、临时交接和早期图稿通过 Git 历史追溯。清理前的版本为 `2034298`。

## 运行时资源

[Linux 调查 Skill](../investigation_skills/linux-unknown-file/SKILL.md)由正式调查流程按需加载。修改后需验证工具调用和报告中的知识边界。
