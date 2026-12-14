# 运行工作台设计

工作台提供从告警到调查报告的操作入口。案件服务管理运行状态，调查引擎决定如何取证，展示层读取记录并提交操作。处置流程止于建议和审批，不向主机下发命令。

## 从场景发起调查

[启动装配](../../../src/threat_agent/bootstrap/demo.py)在服务启动时加载数据源和工具包。[工作台适配](../../../src/threat_agent/bootstrap/workbench_bindings.py)把同一个数据源传给场景浏览、调查、告警接入和检查点恢复。外部数据源加载失败时，排查适配包和配置，避免混用本地样例。

| 入口 | 操作 | 验收重点 |
|---|---|---|
| `/workbench/events` | 浏览场景和告警 | 列表与详情使用同一来源，分页后仍能定位原告警 |
| `POST /api/investigations` | 选择参考数据集和档位 | 返回运行 ID，离线对照和在线调查各有独立入口 |
| `POST /api/events/{event_id}/alerts/{alert_id}/investigate` | 从场景选择告警 | 服务端根据两个 ID 解析记录，避免选错告警 |
| `POST /api/intake` | 提交告警建案 | 由服务端绑定租户和运行身份，保留原始告警供重放 |
| `/workbench` | 查看调查列表和对比结果 | 重放创建新的运行，原运行记录保持可追溯 |

接入新数据源时按[黄区接入指南](../../../docs/provider-v1.md)核对字段、来源和授权范围。可用[插件测试](../../../tests/test_provider_plugins.py)与[报表场景测试](../../../tests/test_wsl_reports.py)验证点选告警的行为。

## 调查详情

`/workbench/runs/{run_id}` 通过四个标签页展示同一运行。

| 标签页 | 内容 |
|---|---|
| 执行轨迹 | 按轮查看模型调用、工具返回和阶段事件。运行过程中通过 SSE 接收新事件。 |
| 研判结果与处置 | 阅读正式报告、证据引用和独立的处置建议。通过证据抽屉核对引用内容。 |
| AI 对话 | 按需读取对话投影。只有预览或记录不完整时，页面明确提示缺失。 |
| 运行时与调测 | 查看知识咨询、调查技能、调用限制和检查点。 |

修改页面时运行[页面测试](../../../tests/test_workbench_pages.py)、[脚本语法测试](../../../tests/test_workbench_script_syntax.py)和[对话回放测试](../../../tests/test_conversation_replay.py)。页面和接口应使用相同的状态与枚举说明。

## 持久化、审批和恢复

- [运行服务](../../../src/threat_agent/case_management/application/run_service.py)负责运行状态写入，保存事件、产物和失败信息。启动恢复时将未结束的活跃任务标记为失败，待审批记录单独处理。运行超时后丢弃迟到的结果。
- [审批服务](../../../src/threat_agent/case_management/application/approval_service.py)支持接受、编辑、驳回和忽略。编辑后的方案需要重新校验，决策写入审计。演示环境的建议审批不代表已执行处置。
- [调试服务](../../../src/threat_agent/case_management/application/debug_service.py)使用检查点端口恢复运行。审批和调试不能同时恢复同一运行。告警来源支持检查点列表和恢复，状态摘要尚未提供。通过 `WORKBENCH_DEBUG_ENABLED` 控制调试入口。
- 运行账本与检查点分开存储。默认使用 SQLite，重启后查询既有产物、重放调查和恢复检查点是三种不同操作。

对应回归见[运行生命周期](../../../tests/test_run_service.py)、[审批并发](../../../tests/test_approval_flow.py)和[调试恢复](../../../tests/test_debug_service.py)。

## 观测、评测与共享边界

Langfuse 是可选的观测后端。观测失败时，调查仍由本地运行服务管理。[观测测试](../../../tests/test_observability.py)与[架构测试](../../../tests/test_architecture_dependencies.py)约束故障隔离和模块依赖。

评测页展示[评测框架](../16-agent-eval-framework/README.md)生成的产物。修改基线展示或任务启动逻辑时运行[评测工作台测试](../../../tests/test_eval_workbench.py)。

工作台尚未提供用户认证和角色授权。公开演示只应提供已批准的样例和只读接口，在服务端限制写入、模型配置、调试和审计访问。模型消息、工具结果、原始记录和报告可能含敏感信息，接入真实数据前需要单独审核可见范围。
