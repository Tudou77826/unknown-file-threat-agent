---
name: linux-backdoor-investigation
description: Linux 后门、隐蔽驻留与 C2 外联专项调查方法论：覆盖后门落地与伪装、提权劫持、持久化机制、远控信道验证与合法运维代理反证核查。
license: Internal
---

# Linux 后门与持久化调查技能

## 1. 适用触发场景

当告警或初步线索涉及以下任一特征时，按需加载本技能：
- 可疑 ELF、脚本、`.so` 动态库或 `.ko` 内核模块落盘并执行；
- 疑似 systemd 服务、cron 定时任务、`rc.local`、SSH `authorized_keys` 或异常高权账号驻留；
- 主机向非常规外部端点建立周期性回连（Beacon）或可疑隧道/远控连接。

## 2. 专项调查顺序

1. **锚定可疑载荷与执行链**：先调用 `search_entities`、`explore_entity` 定位文件与进程实体，再调用 `query_process_activities` 确认是否真实执行、父进程入口（如 Web 服务、SSH 会话、shell 脚本）、命令行参数及运行用户 `euid`。
2. **核查文件来源、伪装与篡改**：
   - 调用 `query_file_activities` 追踪文件写入、权限变更（`chmod +x`、`setuid`）、复制到系统目录（如 `/usr/local/sbin`）或时间戳回拨（Timestomp）痕迹；
   - 比较写入与执行时的路径、文件版本及进程实例，核对执行时使用的具体文件。
3. **核查持久化与隐蔽驻留**：
   - 调用 `query_service_activities` 检查 systemd unit 写入、`enable` 与实际拉起记录；
   - 调用 `query_file_activities` 排查 `/etc/cron.d`、crontab、`/etc/rc.local`、`~/.ssh/authorized_keys`、`LD_PRELOAD` 与 shell profile 变更；
   - 调用 `query_authentication_activities` 检查是否创建异常账号（如 UID 0 隐藏账号）或使用新追加公钥完成 SSH 登录。
4. **核查 C2 外联与远控特征**：
   - 调用 `query_network_activities` 与 `query_socket_activities` 查看外连目标 IP/端口、连接频次、持续时长与上下行流量特征；
   - 必要时调用 `calculate_activity_metrics` 统计连接周期性与频次分布，区分一次性探测与持续 C2 回连。
5. **业务基线与合法代理反证**：
   - 用进程、文件与服务事件重建监控采集、配置下发或部署任务的实际行为；
   - 关联具体会话的请求、响应、派生进程和结果，检查正常任务是否解释这些活动。
6. **关键证据原文核对**：对支撑定性的核心活动调用 `get_raw_records` 核对原始字段（仅传入本次运行查询返回的 `activity_id`）。

## 3. 证据分级与定性纪律

- **仅文件落盘 / 静态可疑**：无执行且无外联与有效驻留证据时，不得直接定性为确认后门。
- **高度疑似恶意**：需同时具备「真实执行」+「周期性/异常外联或有效持久化驻留」，且实际交互、任务内容或后续影响支持该解释。
- **确认恶意**：需形成完整证据链（如隐藏/伪装载荷执行 + 有效持久化或明确远控交互/二阶段派生），且排除合法监控代理与运维配置管理。
- **强约束**：单独出现 `root` 执行、systemd/cron 写入或 SSH 登录均不足以定性；本技能仅指导排查流程，不得作为案件事实写入报告证据。
