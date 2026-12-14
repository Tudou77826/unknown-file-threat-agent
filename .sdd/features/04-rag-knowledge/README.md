# RAG Knowledge

RAG Knowledge 为研判和处置建议提供受权限、版本和来源约束的知识检索。它与安全遥测查询分离。

## 文档

- [requirements.md](requirements.md)
- [design.md](design.md)
- [rag-adapter-requirements-design.md](rag-adapter-requirements-design.md)：安全知识能力与供应方无关 RAG 适配层的目标边界。
- [knowledge-model.md](knowledge-model.md)
- [retrieval-policy.md](retrieval-policy.md)
- [verification.md](verification.md)

## 价值优先级

1. 组织处置 SOP、审批、业务约束和回滚手册。
2. 调查方法、产品文档和威胁知识。
3. 经质量控制的历史案件和复盘。

目前已实现知识服务、供应方适配、参考语料和 [ATT&CK 文件检索](../18-attack-knowledge-corpus/README.md)。组织内部数据和权限仍需在接入时验证。参见[适配层设计](rag-adapter-requirements-design.md)和[验收记录](rk-acceptance.md)。
