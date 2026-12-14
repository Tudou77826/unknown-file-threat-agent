# Judgment Engine

研判引擎以 LLM 为调查与解释核心，通过结构化证据查询、确定性计算和结论校验形成可审计的 `JudgmentResult`。

## 文档

- [requirements.md](requirements.md)
- [design.md](design.md)
- [evidence-model.md](evidence-model.md)
- [tool-contract.md](tool-contract.md)
- [verdict-policy.md](verdict-policy.md)
- [verification.md](verification.md)
- [scenarios/](scenarios/common.md)

## 当前状态

正式调查使用 [create_agent 和中间件](../15-agent-middleware-foundation/README.md)调用数据工具，模型提出候选结论，系统验证引用并执行[证据门槛](../09-evidence-gated-judgment/README.md)。场景文档用于说明调查问题，数据源和工具扩展见[黄区接入指南](../../../docs/provider-v1.md)。

运行时调查知识位于 [`investigation_skills/linux-unknown-file/SKILL.md`](../../../investigation_skills/linux-unknown-file/SKILL.md)，保持原路径。
