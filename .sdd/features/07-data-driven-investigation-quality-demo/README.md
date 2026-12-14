# Data-Driven Investigation Quality Demo

本 Feature 建设一套可重复的参考数据底座和对照演示，用同一告警、同一引擎和不同数据源 Coverage，展示数据源如何决定研判质量上限。同时将部署与运行配置统一收口到项目根目录 `.env`。

## 状态

两个内置场景分别提供 L0～L3 四档数据。离线对照命令根据可见数据生成就绪度，业务评测可在各档位运行模型。工作台调查使用所选数据源的可见记录，不按档位裁剪。

## 文档

- [requirements.md](requirements.md)：范围、约束和验收条件。
- [design.md](design.md)：对照实验、参考数据底座和展示设计。
- [configuration.md](configuration.md)：根目录 `.env` 的配置边界与配置项。
- [verification.md](verification.md)：验收方法和业务展示口径。

## 业务结论

Demo 不证明生产环境准确率。它证明数据完整性同时决定攻击确认能力和误报排除能力，并把生产数据底座需要提供的数据能力转换为可检查清单。

[历史对照记录](verification.md)保留了当时的样本结论。验证当前模型时应固定数据版本和配置，重新运行评测。
