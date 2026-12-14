# 调查结论的证据门槛

模型根据调查结果提出结论。发布时，系统只计算结论实际引用且本次调查可追溯的活动。未引用的查询结果、知识条目和 Skill 说明都不能补足证据。

| 威胁类型 | 确认恶意所需的最低证据 |
|---|---|
| 后门通信 | 执行和网络连接 |
| 数据外传 | 文件变更和网络连接 |
| 勒索 | 文件变更 |

缺少必要证据时，`gate_verdict` 将“确认恶意”降为“可疑”并写明缺口。该检查不会升级结论。其他和未知类型没有额外的类型门槛，仍须通过报告引用校验。

修改[证据门槛](../../../src/threat_agent/judgment/application/evidence_gate.py)时，运行[门槛测试](../../../tests/test_evidence_gate.py)和[报告引用测试](../../../tests/test_report_grounding.py)。修复和兜底见[报告发布](../14-evidence-grounded-report-repair/README.md)。
