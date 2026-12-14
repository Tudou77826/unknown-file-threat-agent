# Runtime Convergence and Investigation Data Port Design

## 1. 调查路径

工作台和调查 API 使用 `MiddlewareJudgmentRunner`，通过 `create_agent` 运行工具循环。`CaseGraph` 管理案件生命周期、处置建议与审批中断。调用方不能切换调查运行时，带有旧 `runtime` 字段的调查请求会返回 422。

调查指令由 `judgment/application/investigation_prompt.py` 提供。报告校验、修复和发布由 `judgment/application/report_pipeline.py` 编排。回归测试通过正式运行时注入脚本模型，检查模型消息、工具调用和发布结果。

## 2. 调查数据访问 Port

InvestigationDataPort 聚合单次调查需要的以下读取能力：

| 能力 | Port 操作 | 责任 |
|---|---|---|
| 按领域查询活动 | query_process/network/socket/file/service/package/asset/extension | 返回带接口定义与执行边界的活动结果 |
| 实体与关系 | resolve_entity、find_relations | 隐藏实体别名与关系存储实现 |
| 实体时间线 | list_entity_timeline | 在 Adapter 内执行时间、主机、分页和来源可见性限制 |
| 原始记录 | get_raw_record | 只在活动仍对当前数据 Profile 可见时返回托管载荷 |
| 指标输入 | get_activities | 向确定性指标计算提供已授权活动，而非数据库对象 |

SQLiteInvestigationDataAdapter 是首期实现。它内部组合
SQLiteActivityQueryAdapter 和 SQLiteActivityStore；两者不再穿透到
judgment。可见数据源限制必须同时作用于领域查询、时间线、原始记录和关系
读取，避免 Profile 仅限制一种读取路径。

## 3. 调用关系

~~~mermaid
flowchart LR
    UI[Workbench] --> API[Investigation API]
    API --> RUN[RunService]
    RUN --> CASE[CaseGraph: lifecycle and approval]
    CASE --> AGENT[MiddlewareJudgmentRunner]
    AGENT --> GW[InvestigationToolGateway]
    GW --> PORT[InvestigationDataPort]
    PORT --> SQLITE[Local SQLite adapter]
    PORT --> PROVIDER[Installed provider]
    AGENT --> REPORT[Report publication pipeline]
~~~

依赖方向为：

1. judgment → data_foundation.ports；
2. data_foundation.adapters → SQLite 或未来 Provider SDK；
3. bootstrap 负责将具体 Adapter 注入网关；
4. case_management 只消费 JudgmentStagePort.compiled，不依赖某个具体研判实现。

## 4. 验收标准

| 编号 | 验收条件 |
|---|---|
| RC-01 | investigation_tools.py 不出现 SQLiteActivityStore 或 SQLiteActivityQueryAdapter，架构测试锁定该约束。 |
| RC-02 | 同一数据 Profile 下，隐藏来源不能经实体时间线、原始记录或指标活动读取绕过。 |
| RC-03 | run_demo_profile、RunService.start 与 API 路由均无 runtime 选择参数。 |
| RC-04 | 页面不包含运行时选择控件；旧 runtime 请求被严格拒绝。 |
| RC-05 | MiddlewareJudgmentRunner 继续覆盖正常完成、预算降级和边界拒绝三类路径。 |
| RC-06 | CI 从 lockfile 创建环境，执行完整测试和真实 CLI help 命令。 |

## 5. 非目标与关联限制

本次不改变 Feature 08 已记录的生产化缺口：活动中断后的任务恢复、可信身份、
RBAC、真实租户解析和受控事件展示仍未交付。运行时收敛不能被解释为这些能力已经
具备。
