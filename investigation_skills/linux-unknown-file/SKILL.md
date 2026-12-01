---
name: linux-unknown-file
description: Linux 未知文件告警标准调查方法论：覆盖实体定位、执行与进程链验证、外联/C2、持久化、数据泄露、勒索迹象与良性反证核查。
license: Internal
---

# Linux 未知文件调查技能

## 1. 标准调查顺序

1. **锚定实体与起点**：告警中的文件路径、哈希、进程链仅为待核实线索。先用 `search_entities` 查找目标主机、文件与进程实体引用，再用 `explore_entity` 查看已有关系和来源活动。
2. **核实执行与进程血缘**：调用 `query_process_activities` 验证未知文件是否真实执行、由谁启动（父子进程、命令行、运行账号 `euid`、会话与时间）。
3. **追踪文件来源与落地**：用 `query_file_activities` 核对创建、替换或写入文件的进程，再与本次执行实例关联。
4. **核查运行时行为**：
   - 外联/远控：调用 `query_network_activities` 与 `query_socket_activities` 查看目标端点、协议、周期连接与收发流量；必要时用 `calculate_activity_metrics` 统计连接模式或传输汇总。
   - 持久化：调用 `query_service_activities` 检查 systemd 服务写入、启用与启动；结合 `query_file_activities` 检查 cron、authorized_keys、shell profile 等配置。
   - 账号与认证：调用 `query_authentication_activities` 检查 SSH/PAM 登录与 `su`/`sudo` 切换记录，确认凭据是否被真实使用。
   - 扩展与应用上下文：按需调用 `query_extension_activities` 与 `query_related_alerts` 获取应用会话、远端指令响应或关联告警线索。
5. **反证与业务基线核查**：比较同账号实际执行的任务、进程参数、访问对象和结果，检验正常维护是否解释本次行为。
6. **原文核对与收敛**：对关键结论所依赖的活动，调用 `get_raw_records` 核对原始记录（仅可传入本次运行已返回的 `activity_id`）。

## 2. 场景化判定要点

### 后门 / C2
- 实际执行是前提；仅文件落地或静态扫描命中不足以确认 C2。
- 周期性外联属于可疑信号，叠加有效持久化（服务/定时任务实际启用或执行）支持高度疑似恶意。
- 确认恶意需要明确的远控指令/任务交互证据，并把交互与本次执行实例关联。

### 数据泄露
- 区分探索、读取、打包暂存与实际外传，不能用单一指标下结论：
  - 敏感文件访问需证实读取成功，而非仅路径提及或拒绝访问；
  - 需通过进程实例与时间关联将敏感访问、暂存归档与 `query_network_activities` / `query_socket_activities` 外传行为串成完整链路；
  - 核查本次读写对象、传输方向和接收记录是否与实际备份、监控或同步任务相符。

### 勒索
- 区分尝试性命令与实际破坏：核实批量文件改写/重命名/加密迹象、备份或快照删除是否真实成功，以及是否伴随勒索信生成。
- 对照日志轮转、压缩归档与部署任务实际处理的路径和产物。

## 3. 强约束与反证纪律

- **未知 ≠ 恶意**：位于 `/tmp`、`root` 执行、SSH/shell/systemd/cron 单独出现均不构成恶意证明。
- **空结果 ≠ 未发生**：查询返回空只说明当前数据源与过滤条件下未命中，需结合覆盖范围记录为未确认事项。
- **引用边界**：`get_raw_records` 与 `calculate_activity_metrics` 只能引用本次运行活动查询返回的 `activity_id`，禁止使用告警上下文里的实体 ID 或自行构造 ID。
- **技能定位**：本技能仅用于指导调查步骤与核查清单，不得作为案件事实写入报告证据引用。
