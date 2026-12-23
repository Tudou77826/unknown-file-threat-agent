# Evidence-Grounded Report Repair

本 Feature 修复正式报告可能“删除失效引用但保留原结论”的可信性缺口。引用、事实陈述与 Verdict 被视为同一语义单元：引用校验失败时，系统要求 LLM 在授权证据白名单内重新研判，而不是为原结论替换或删除引用；确定性代码负责最终校验，修复耗尽后只允许发布明确标记的证据不足兜底报告。

该设计同时分离候选报告、校验、重新研判和正式发布职责，使报告链路完成需求后比当前结构更清晰。

## 文档

- [design.md](design.md)：问题、发布不变量、重新研判流程、职责边界和验收门槛。

## 状态

产品方向已确认。已实施：`ReportGroundingValidator`（8 个稳定问题码）、`ReportRepairCoordinator`（授权证据白名单重新研判）、`VerdictEvidenceGate`（能力只从 Verdict 实际引用计算）、`ReportPublisher`（唯一正式报告构造点）与 `DeterministicFallbackBuilder`（`fallback + insufficient_evidence` 兜底）；`_sanitize_report` 静默修复路径删除；`publication_status` 进入契约并约束 Response Advisory 高影响建议与 Presentation 展示。单元与架构测试通过；真实 LLM 端到端回归已跑通：良性数据集触发一次接地校验失败后经白名单重新研判 grounded 发布，恶意数据集草稿一次通过未增加模型调用，发布不变量全程成立。

## 交付前的审核

引用和格式通过后，报告在交付前再过两项检查，两项同时进行：

1. **审结论**：查到的记录够不够下这个结论。写报告和审核用同一份标准，即[report_review.py](../../../src/threat_agent/judgment/application/report_review.py)里的 `VERDICT_STANDARD`。
2. **改句子**：写错的句子由审核直接给出改好的说法，程序替换，不重写报告，也不能改动结论。

审核自己列出了有害动作却判“正常”时，程序按“不同意结论”处理，重定一次结论。判断的是告警牵出来的整件事，不只是告警文件本身。

只有审核不同意结论时才补查：最多一轮、最多 3 个查询，只查审核点名的那件事；查完重写一次报告，结论就此定下，不再复审。审核自己失败时，报告按原内容交付，不中断调查。

底座采不到二进制的内部内容，所以“没看过程序内部”不能单独作为改成“证据不足”的理由。改动这份标准后，必须用整套题重考，看审核改对了几道、改错了几道。
