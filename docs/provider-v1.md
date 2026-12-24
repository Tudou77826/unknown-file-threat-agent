# 黄区开发与接入指南 · v1

接入时先选一条能回查原始日志的文件告警。完成第一轮接入后，分析员应能在工作台找到它、查看关联活动、发起调查，并从调查轨迹核对来源记录。

| 谁负责 | 在哪里改 |
|---|---|
| 蓝区内核开发者 | 维护[公开接口](../src/threat_agent/plugins/v1.py)、工作台、调查流程、工具注册和证据校验 |
| 黄区适配开发者 | 在独立仓库维护驱动、表映射、查询、权限和业务工具。宿主类型统一从 `threat_agent.plugins.v1` 导入 |
| 黄区部署人员 | 在黄区安装内核与适配包，配置只读连接、获准使用的模型和运行数据目录。真实表结构、凭据和调查数据留在黄区 |

## 1. 用示例确认环境

在一份干净的项目检出目录中，用 PowerShell 执行。需要 Python 3.10+ 和 uv。已有项目环境可跳过第一行。

```powershell
uv sync --extra dev --locked
uv pip install --no-deps ./examples/standalone_provider
$env:SECAGENT_DATA_PROVIDER = "training"
$env:SECAGENT_TOOL_PACKS = "exports"
$env:THREAT_AGENT_INTAKE_ENABLED = "false"
uv run --no-sync threat-agent-demo --check-provider
```

预期输出如下。

```text
v1 · training · 业务工具 1 个 · 活动类型 1 个 · 告警读取、详情、活动分页及建案映射通过

每类数据（用 1 台告警主机试查）
  没接 · 查进程 query_process_activities
      影响：看不到文件有没有运行、谁启动的、带了什么参数
  有数据 · 查文件变更 query_file_activities · 抽到 4 条，查询条件都有效
      注意：acting_process_ref 全是空的，看不出是哪个进程改的
  没接 · 读文件内容 query_file_contents
      影响：读不到脚本和配置写了什么，只能靠命令行和文件名猜用途
  ……

对判断的影响
  按抽到的记录，这几类告警即使查得再全也不会判“确认恶意”：后门、数据外传

合计：14 类里 3 类有数据，1 处要注意
```

第一行说明能不能打开告警和建案。下面逐类说明接没接上、缺了会影响什么、查询条件有没有真的生效。“没接”不是错误，按影响决定先补哪一类。

自检从最近几条告警里取主机，每类抽最多 50 条，再拿其中一条把每个查询条件试一遍，一共约一百次小查询。它不会创建案件、调用模型或执行业务工具，也不输出记录内容。若来源没有告警，就不知道该查哪台主机，逐类检查会跳过。

```powershell
uv run --no-sync threat-agent-demo --serve
```

打开[场景数据集](http://127.0.0.1:8000/workbench/events)。如设置了 `THREAT_AGENT_API_PORT`，请替换端口。示例有两条同主机、同哈希的合成告警，案件 ID 应当不同。打开“报表/甲”，应看到两条关联活动，搜索 `write` 后剩一条。**点击“发起调查”会调用已配置的模型。**

## 2. 在黄区创建独立适配包

复制[示例目录](../examples/standalone_provider)到黄区仓库。修改[包配置](../examples/standalone_provider/pyproject.toml)中的发行包名、Python 包目录、`[tool.setuptools]` 和入口声明。下面用 `site_adapter` 作为示例包目录。

```toml
[project.entry-points."secagent.providers.v1"]
site = "site_adapter:connect"

[project.entry-points."secagent.tools.v1"]
reports = "site_adapter.exports:tools"
```

两种入口可分别启用。数据源工厂 `connect(context)` 返回 `DataProvider`。独立工具包工厂 `tools(context)` 返回一组 `ToolSpec`。只接数据时可以省略工具包入口。

| 配置项 | 用法 |
|---|---|
| `SECAGENT_DATA_PROVIDER` | 选一个已安装的入口，如 `site`。默认 `local` 使用本地演练 |
| `SECAGENT_PROVIDER_CONFIG` | 黄区配置文件的绝对路径。工厂从 `context.config_path` 读取，格式由插件定义 |
| `SECAGENT_TOOL_PACKS` | 独立工具包入口名，如 `reports`。多个名称用英文逗号分隔，默认不启用 |

把数据库驱动加入黄区包的依赖。将适配包及依赖安装到运行内核的同一个 Python 环境，切换上表配置，并重新执行自检。示例使用的 `--no-deps` 只适合依赖均已安装的环境。后续若执行 `uv sync`，应将适配包纳入部署依赖，防止它被移除。

插件在宿主进程内执行，只安装可信包。使用只读账号，支持并发查询并设置超时。需要共用连接池时，在工厂中创建，随 `DataProvider.close` 释放。关闭外部数据源前，宿主会等待运行中的调查退出。

## 3. 先接通一条告警，再扩展数据域

按下表顺序替换[示例 Reader](../examples/standalone_provider/secagent_example/__init__.py)的数据读取逻辑。可用 `SituationalAwarenessDataAdapter` 组合已经实现的能力。

| 黄区数据 | 适配方法 | 应核对的结果 |
|---|---|---|
| 规则告警表 | `query_alerts`、`get_alert` | 列表、详情和发起调查回查到同一条告警。分页不重复，主机与时间筛选生效 |
| 活动统计表 | `summarize` | `alert=None` 返回可见范围的概览，传入告警时只统计相关活动。计数和明细采用相同的时间与去重口径 |
| ETL 活动明细 | `activities`、`query_file` 等领域查询 | 工作台和 Agent 能查到同一活动 ID。`activities` 从第 1 页开始，`total` 是过滤后的总数 |
| 原始日志 | `get_activities`、`get_raw_record` | 用调查返回的活动 ID 回查到对应来源记录，抽查时间、主机、路径和动作 |
| 业务聚合表 | 自定义工具 | 导出次数等统计用于发现线索。要核实具体行为，继续查询活动明细和原文 |
| 实体索引 | `search_entities`、`resolve_entity`、`find_relations`、`list_entity_timeline` | 保留来源标识。不同来源中同名的实体先作为候选线索 |

`query_file` 应支持按完整路径 `paths` 过滤，`query_extension` 应支持按关键词 `mentions` 过滤。调查开场要靠它们查出告警文件在这个路径上的全部改动，以及提到它的变更单和运维记录。旧适配包不改也能用：宿主会把返回的这一页再筛一遍，但有用的记录可能排在后面几页，所以仍建议在数据源里过滤。文件活动请填写 `path` 和 `content_digest`，没有哈希就无法和变更单核对。

### 程序不会报错、但要照着填的约定

填错了不会报错，只会让调查少看到东西。自检会检查这几项。

| 数据 | 约定 |
|---|---|
| 文件内容 | 作为扩展活动由 `query_extension` 提供。`extension.source_event_type` 填 `file_content`，`extension.source_data` 里放 `path` 和 `content` |
| 文件属性 | 同上，`source_event_type` 填 `file_stat_snapshot`，`source_data` 里放 `path`、属主、权限和时间 |
| 变更单、运维记录 | 作为扩展活动，正文放进 `extension.source_data`。模型能看到整份内容，超过 4000 字会截断 |
| 其他活动的补充字段 | 放进 `extension.source_data`。模型只看得到[固定的一批字段名](../src/threat_agent/judgment/application/tool_observation.py)，其余的要靠“读原始记录”才看得到 |
| 信誉、签名、批准一类的评价 | `source_event_type` 是 `file_reputation`、`source_assessment`、`approved_endpoint`、`package_provenance` 的记录会被剔除，不当证据 |
| 主机名 | 告警里的 `host_ref` 和活动里的 `host_ref` 要是同一种写法，否则一条关联活动都查不到 |

### 告警和活动如何对应

- **告警身份**由来源分区 `tenant_id`、来源系统 `source_system` 和记录 ID `source_record_id` 共同确定。保留源端稳定主键。同主机、同哈希的两次告警仍可分别调查。
- **建案字段**包括主机 `host_ref`、路径 `file_path` 和 `file_hash`。哈希算法填 `sha256`，摘要为 64 位十六进制。主机是告警必填字段，缺路径或有效 SHA-256 时页面会说明无法发起调查的原因。
- **活动身份**使用在可见范围内唯一且稳定的 `activity_id`。保留 `source_record_id`、`raw_record_ref` 和实际发生时间 `observed_at`。按查询条件完成过滤与分页后，再用 `build_activity_result` 封装执行范围和证据引用。

宿主提供运行身份，`AlertKey.tenant_id` 表示来源分区。适配包负责校验每次读取的权限，包括按 ID 回查。场景地址里的来源键可以解码，不能用作授权凭证或存放密钥。服务端在发起调查时重新读取告警。

## 4. 增加业务调查工具

参考[导出统计工具](../examples/standalone_provider/secagent_example/exports.py)。在黄区增加一个模块，用 `StrictModel` 定义参数，用 `ToolSpec` 声明工具名、描述、参数模型、示例和执行函数。将它加入现有工厂的返回值。与数据源共用连接的工具也可直接放到 `DataProvider.tools`。

`ToolSpec` 的 `label` 可选，填中文名后，工作台和调查梳理会显示它，不填就显示工具名。

执行函数接收已校验参数和宿主传入的运行上下文。运行身份与范围由宿主提供。工具只做查询，返回值决定后续用途。

| 返回类型 | 调查中的用途 |
|---|---|
| `ToolObservation` | 统计、业务解释和待核实线索。保留调用轨迹，不授予新的活动引用 |
| `ActivityQueryResult` | 可复核的活动。使用当前运行身份和唯一查询 ID，保留来源、执行范围和原文引用，经校验后进入证据列表 |

示例工具 `query_export_totals` 查询 `report-host` 时返回计数 2。可在项目根目录运行 `uv run --no-sync pytest tests/test_provider_plugins.py`，用脚本模型验证从统计线索到活动和原始记录的调用过程。该测试使用合成数据。

## 5. 联调、升级与回退

首次在黄区验收时，先关闭自动接入，用一条已知告警人工核对列表、详情、活动和原文。再发起调查，核对工具参数、证据引用和调查历史。需要自动建案时才启用 `THREAT_AGENT_INTAKE_ENABLED=true`，用测试告警验证连续轮询不会重复建案。只读源支持手工建案，手工输入保存在运行记录中。

| 现象 | 优先检查 |
|---|---|
| 启动报告入口不存在或重名 | 检查当前 Python 环境、已安装包的入口组与入口名。配置错误会阻止启动 |
| 自检提示未返回告警 | 检查来源账号可见范围、查询条件和样本时间。没有样本时，详情和建案映射仍待验证 |
| 自检说某个条件没有生效 | 适配包收到了这个条件但没有用来过滤。按条件名补上，再跑一次自检 |
| 有概览，明细为空 | 对照告警关联键、时区、聚合窗口、去重条件和明细留存周期 |
| 工具提示不支持或查询失败 | 缺失能力返回 `UnsupportedDataQuery`，依赖故障返回 `DataQueryFailed`，查询成功且无匹配时返回空页。异常和工具结果进入轨迹前应脱敏 |

**升级内核时**，保留原适配包和运行状态备份，只替换测试环境中的内核。重新执行自检，并复查已知告警、业务工具和已有调查的恢复。蓝区可把 `SECAGENT_TEST_PLUGIN_PATH` 指向旧版示例包的独立安装目录，复跑上述测试。v1 的兼容目标是已有适配包无需改动。新增必填参数或改变字段语义时，应提供新版本入口与迁移说明。

**回退时**，恢复原内核及匹配的运行状态。默认运行历史、检查点和轮询进度按数据源存放在 `outputs/providers/<入口名>/`。若指定了 `DEMO_RUNTIME_STORE_PATH`、`THREAT_AGENT_CHECKPOINT_PATH` 或 `THREAT_AGENT_INTAKE_STATE_PATH`，为不同来源分别配置路径。要切回本地演练，在进程环境和 `.env` 中清除上表三个插件配置并重启。
