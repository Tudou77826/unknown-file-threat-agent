# 单轮多工具调用

[正式调查运行时](../../../src/threat_agent/bootstrap/middleware_runtime.py)通过 `create_agent` 绑定[工具注册表](../../../src/threat_agent/judgment/application/tool_registry.py)中的查询工具。一个模型回复可以包含多个调用。

- 每个调用分别执行预算和边界检查，结果通过调用 ID 对应到原请求。
- 同一轮的结果按请求顺序返回模型。需要引用上次查询结果的调用应放在下一轮。
- 模型停止发出工具调用或达到预算上限后，系统用已入账的证据生成报告。

[工具测试](../../../tests/test_llm_investigation_tools.py)覆盖参数约束、结果顺序、调用 ID、预算提醒和自然结束。[边界测试](../../../tests/test_investigation_boundary.py)覆盖越权引用和预算耗尽。
