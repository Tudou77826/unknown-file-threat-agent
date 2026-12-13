# WSL 报表调查实验

在 Windows 的 `unknown-file-threat-agent` 目录执行。使用项目现有的 Python 虚拟环境和 WSL2 的 `Ubuntu-24.04`。

~~~powershell
.\.venv\Scripts\python.exe attack_lab/wsl_reports/run.py --rounds 10 --interval 2 --seed 20261213
~~~

每次创建一个独立的 `outputs/wsl-reports/<时间-编号>` 目录。先打开输出的 `summary.md`，点击规则名称可以看到工作台接收的告警 JSON。只跑正常业务时加 `--profile normal`。默认混合模式运行 1 轮，最多 30 轮，每轮间隔 0–60 秒。种子控制订单内容和任务顺序，进程、端口、时间和记录 ID 由实际运行产生。

## 如何核查

| 每轮任务 | 计划 | 实际写入 | 预期规则结果 |
|---|---|---|---|
| 单部门报表 | 1 个部门 | 1 份 | 无 |
| 批量汇总 | 4 个部门 | 4 份不同内容 | 无 |
| 重复执行 | 1 个部门 | 4 份相同内容 | 重复导出 |
| 部门错配 | 1 个部门 | 1 份其他部门报表 | 超出计划 |

1. 在 `warehouse.sqlite` 查询 `job_rollup` 和 `findings`，按 `job_id` 关联 `export_detail`。
2. 通过明细中的事件 ID 查询 `raw_events`，或在 `events.jsonl` 查找相同记录。每次导出以请求 ID、端口、进程标识和内容摘要关联服务响应与本地文件。
3. `activities.sqlite` 是独立的 SecAgent 调查库。`summary.json` 中每条告警的 `verified.evidence` 给出通过调查工具读回的文件、进程、网络、服务访问和任务计划原文 ID。

规则只读取观测数据。同一任务计划一份文件，且同一摘要出现至少三次、首末间隔不超过 60 秒，触发重复导出。服务返回的报表部门不在任务计划内，触发部门错配。这两类现象不能单独证明恶意或数据外传。

## 工作台

~~~powershell
.\.venv\Scripts\python.exe attack_lab/wsl_reports/open_workbench.py --port 18765
~~~

默认打开最近完成的样本，也可在命令后指定样本目录。进入[场景数据集](http://127.0.0.1:18765/workbench/events)，找到「订单报表导出」。每个端口使用独立的活动库副本和调查记录，已有样本也会在启动时从同目录的 `warehouse.sqlite` 注册任务与告警。两条内置演示案例单独展示。不指定端口时沿用 18763。

- 点「查看数据」，在「活动明细」筛选记录、展开原文。在「导出任务」对照计划部门、实际部门和写入数量，可以单独查看未命中的任务。
- 点「选择告警」，选定一条记录，核对关联活动后点「发起调查」。工作台按实际文件事件 ID 区分同一摘要的不同导出，历史调查链接保存在对应告警下。

采集和浏览不调用模型。启动器关闭自动接入，点击「发起调查」会使用项目配置的模型。前台启动后用 Ctrl+C 结束。若在后台启动，下面的命令按本机监听端口和脚本路径定位实验工作台并停止它。

~~~powershell
Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 18765 -State Listen |
    ForEach-Object { Get-CimInstance Win32_Process -Filter "ProcessId=$($_.OwningProcess)" } |
    Where-Object { $_.CommandLine -match 'attack_lab[\\/]wsl_reports[\\/]open_workbench\.py' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId }
~~~

## 采集边界

Linux 使用独立网络命名空间，只启用回环接口。启动器完成网络设置后降为非特权用户。实验订单留在内存中，报表只写入工作进程的临时目录，退出时清理。不安装系统服务，不修改全局审计配置。每次采集都是有界任务。

进程记录来自进程自身的 procfs 快照，启动时间按内核启动秒数和时钟滴答换算。网络记录来自实际建立的客户端套接字，访问记录来自 HTTP 服务。文件写入由工作进程记录，并核对目录内的 inotify 关闭写入通知、文件大小和摘要。inotify 本身不提供写入者 PID。这套采集只覆盖实验应用。

要连同真实 WSL 执行一起测试，在 PowerShell 设置 `$env:SECAGENT_TEST_WSL='1'`，再执行 `.\.venv\Scripts\python.exe -m pytest tests/test_wsl_reports.py`。
