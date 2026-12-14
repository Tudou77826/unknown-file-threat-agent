# 运行配置

只在项目根目录的 `.env` 里写需要覆盖的配置。命令行覆盖项优先，其次是进程环境变量、`.env` 和代码默认值。相对路径以项目根目录解析。

[配置示例](../../../.env.example)列出常用默认值。[AppSettings.load](../../../src/threat_agent/bootstrap/settings.py)负责读取与校验。[配置测试](../../../tests/test_runtime_settings.py)核对覆盖顺序、示例默认值和密钥脱敏。

| 使用场景 | 配置与边界 |
|---|---|
| 离线对照 | `DEMO_DATA_STORE_PATH` 指定参考库。使用 `--output` 生成各档位的就绪度，无需模型凭据。 |
| 工作台 | `--serve` 启动服务，默认监听 `127.0.0.1:8000`。没有模型配置时可以浏览内置场景。 |
| 调查 | `THREAT_AGENT_API_KEY` 和 `THREAT_AGENT_API_BASE` 配置服务。可共用 `MODEL_NAME` 或分别指定研判、处置模型。报告沿用研判模型，有独立的输出预算和超时。 |
| 预算 | 使用 `JUDGMENT_MAX_ITERATIONS`、`JUDGMENT_MAX_TOOL_CALLS`、`JUDGMENT_MAX_TOTAL_TOKENS` 和 `JUDGMENT_MAX_REPORT_REJUDGMENTS` 控制调查与重判。 |
| 外部数据 | 按[黄区接入指南](../../../docs/provider-v1.md)安装适配包。使用 `--check-provider` 检查读取能力。生产连接和凭据留在部署环境。 |
| 持久化 | 运行记录、检查点和轮询状态分别存储。外部数据源默认按提供方隔离这三类文件，手动指定路径时注意避免共用。 |

工作台包含写接口和运行调试信息。共享演示时只开放必要的只读页面和数据接口，避免公开模型配置、调试与写入入口。
