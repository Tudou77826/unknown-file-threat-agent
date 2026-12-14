# 平台架构迁移

迁移已完成。案件生命周期和审批由 `CaseGraph` 管理，正式调查由 `MiddlewareJudgmentRunner` 执行，处置建议由独立子图生成。数据源和业务工具在启动时装配。

- [总体架构](../../softwareArchitecture.md)说明各模块职责。
- [正式运行时](../15-agent-middleware-foundation/runtime-convergence-design.md)说明调查子图与数据端口。
- [黄区接入指南](../../../docs/provider-v1.md)说明适配包的安装与验收。
- [架构测试](../../../tests/test_architecture_dependencies.py)检查依赖方向与工作台入口。
