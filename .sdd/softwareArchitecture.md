# Unknown-File Security Analysis Platform — Software Architecture

## 1. 架构结论

目标系统由五项核心能力组成：安全数据底座、AI 研判引擎、AI 处置建议、RAG 知识能力和案件治理；具体演进由各 Feature 管理。LLM 是研判与处置建议的核心推理组件；确定性计算、证据模型和策略校验作为引擎内部的可信约束。处置建议与实际执行隔离。

本地工作台通过案件父图挂载 create_agent 调查循环和处置建议子图，支持 SQLite 检查点、审批中断、报告和评测。数据源和业务工具可通过[独立适配包](../docs/provider-v1.md)接入。当前提供本地演练数据、参考知识和 ATT&CK 文件语料，生产数据源、身份系统和组织知识仍需由部署环境对接。

## 2. 系统边界

系统负责：

- 从未知文件告警启动案件；
- 查询安全数据底座中的遥测和业务上下文；
- 形成可追溯的事实、发现、攻击路径和研判结论；
- 生成有条件、可回滚、可审批的处置建议；
- 使用受权限和版本控制的知识增强调查与处置；
- 保存案件、模型调用、工具调用、证据引用、审批和执行审计。

系统不负责替代 EDR、SIEM、数据湖或 SOAR 的底层能力，也不允许 LLM 绕过权限直接执行高风险处置。

## 3. 总体架构

```mermaid
flowchart TB
    subgraph DF["Data Foundation"]
        SRC["安全遥测与业务数据"] --> NORM["规范化安全事件模型"]
        NORM --> STORE["实时与历史存储"]
        STORE --> QUERY["统一查询接口"]
        EXISTING["已有态势感知数据库 / IR"] --> ADAPTER["数据适配模块（Feature 20，目标设计）"]
        ADAPTER --> QUERY
    end

    subgraph JE["Judgment Engine"]
        JL["LLM 研判循环"]
        JC["案件上下文"]
        JT["调查与计算工具"]
        JV["证据门槛与 Verdict Validator"]
        JL --> JT --> JC --> JL
        JC --> JV
    end

    subgraph RK["RAG Knowledge"]
        KB["调查知识 / 组织策略 / 历史案件"] --> RET["带 ACL、版本和引用的检索"]
    end

    subgraph RA["Response Advisory"]
        RL["LLM 处置建议循环"] --> RP["结构化 ResponsePlan"]
        RP --> RV["动作风险与策略校验"]
    end

    subgraph CG["Case & Governance"]
        CASE["案件生命周期与持久化"]
        IAM["身份、Scope 与审批"]
        AUDIT["运行与执行审计"]
        EXEC["SOAR / EDR / IAM"]
    end

    QUERY --> JT
    RET --> JL
    RET --> RL
    JV -->|"JudgmentResult"| RL
    QUERY --> RL
    JC --> CASE
    RV --> IAM --> EXEC
    CASE --> AUDIT
    EXEC --> AUDIT
```

## 4. 核心数据流

1. 告警进入案件治理模块并生成 `InitialCase`。
2. 研判引擎读取案件锚点，通过结构化工具查询数据底座。
3. 数据底座返回规范化事件和 Coverage；RAG 只返回知识，不返回案件事实。
4. LLM 形成假设并选择调查方向，确定性工具完成关联和计算。
5. Verdict Validator 形成 `JudgmentResult`，包括支持证据、反证、影响范围和限制。
6. 处置建议引擎读取 `JudgmentResult`，补充资产、业务和策略上下文，生成 `ResponsePlan`。
7. Policy 和人工审批决定动作是否进入执行系统；执行结果写回案件审计。

## 5. 关键边界

### 数据查询与 RAG

进程、文件、网络、身份和资产记录通过结构化查询获得；调查手册、组织 SOP、威胁知识和历史复盘通过 RAG 获得。RAG 文档不能单独证明当前案件发生了某个行为。

### 已有数据平台接入

[Feature 20](features/20-situational-awareness-data-adapter/README.md) 的适配包沿用 `InvestigationDataPort`，在包内封装数据库查询、IR 调用和字段转换。

### 研判与处置

研判回答“发生了什么”；处置建议回答“应该怎么做”。处置循环不得修改已验证的 Fact、Finding 或 Verdict，只能基于风险采取更保守或更积极的建议。

### 建议与执行

LLM 只生成结构化建议。实际执行必须经过动作白名单、身份权限、风险分级、幂等检查和审批策略。

## 6. 当前实现映射

| 目标组件 | 当前实现 | 差距 |
|---|---|---|
| 数据底座 | `data_foundation`：`InvestigationDataPort`、JSONL/Fixture Adapter、SQLite 参考存储、Data Profile、Coverage | 参考存储不是生产数据湖；无生产连接器和数据级 RBAC |
| 研判引擎 | `judgment` + `agent_middleware`：create_agent 工具循环、边界、预算、压缩、报告接地 | 场景和规则仍集中注册，真实模型需部署配置 |
| RAG | `knowledge` 负责参考语料、ATT&CK 文件检索和供应方路由 | 组织知识、权限与质量评估仍需对接 |
| 处置建议 | `response_advisory`：原生子图、Response Policy、`ResponseContextPort`、参考资产上下文 | 无真实动作执行和组织策略知识 |
| 案件治理 | `case_management`：父图、内存/SQLite Checkpoint、interrupt、结果提交 | 无生产队列、身份系统、审计存储和执行集成；运行中任务尚不能在进程重启后续跑 |
| 输出展示 | `presentation`：案件及 L0～L3 对照读模型、只读 API、HTML 和契约序列化 | 当前为进程内读模型，未接生产读库；调查 API 仍是本地 Demo，未具备认证、RBAC 与受控事件展示边界 |

## 7. 代码组织与依赖方向

```text
src/threat_agent/
├── bootstrap/          # 配置、依赖组装和 CLI
├── contracts/          # 跨模块稳定 DTO，不依赖业务模块
├── case_management/    # 父图、审批、Checkpoint、结果提交
├── data_foundation/    # 证据查询端口与数据适配器
├── judgment/           # 研判 domain/application/ports/adapters
├── response_advisory/  # 处置 domain/application/ports/adapters
├── knowledge/          # 知识服务、供应方端口和语料适配器
├── presentation/       # 只读 API、Store 和契约序列化
├── agent_middleware/   # 独立中间件包（边界/预算/上下文治理）
├── agent_eval/         # 跨项目评测内核（Feature 16）
├── capability_validation/  # 能力验证 Case/Replay 契约（Feature 19）
└── shared/             # ID、基础模型等无业务含义代码
```

依赖约束如下：

- `contracts` 和 `shared` 不依赖任何业务能力；
- `agent_middleware`、`agent_eval`、`capability_validation` 为独立抽包，不 import 任何其他 threat_agent 子包（与主干的对齐由测试外侧保证）；
- `data_foundation` 不依赖案件、研判、处置或展示流程；
- `judgment` 只消费数据 Port，不直接依赖 SQLite 或外部安全平台 SDK；
- `presentation` 只消费稳定契约，不读取调查状态或 Checkpoint；
- 具体 Adapter 在 `bootstrap` 中组装，业务模块不依赖 `bootstrap`；
- 案件管理可以调用两个子图，两个子图之间只传递 `JudgmentResult`。

上述规则由 `tests/test_architecture_dependencies.py` 自动检查。

## 8. 后续演进

1. 由黄区按 Feature 20 接入真实数据，核对字段语义、权限和查询性能。
2. 将 Checkpoint、案件读模型、身份和审计迁入生产存储与服务。
3. 为组织知识接入检索和访问控制。
4. 验证处置建议、审批记录和人工交接，当前交付范围止于建议。
5. 通过独立工具包扩展业务查询，用适配包契约测试验证内核升级。

## 9. 详细设计入口

- [Data Foundation](features/01-data-foundation/README.md)
- [Judgment Engine](features/02-judgment-engine/README.md)
- [Response Advisory](features/03-response-advisory/README.md)
- [RAG Knowledge](features/04-rag-knowledge/README.md)
- [Case Governance](features/05-case-governance/README.md)
- [Data-Driven Investigation Quality Demo](features/07-data-driven-investigation-quality-demo/README.md)
- [态势感知数据适配模块](features/20-situational-awareness-data-adapter/README.md)
- [Architecture Decisions](shared/architecture-decisions.md)
