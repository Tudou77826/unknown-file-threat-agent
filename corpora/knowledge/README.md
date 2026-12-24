# 自己补的知识

一类一个文件，加一条就是在文件里加一段，不用改代码。ATT&CK 手法库另外放在 `corpora/attack_technique.jsonl`。

| 文件 | 写什么 | 什么时候会用到 |
|---|---|---|
| `analyst_judgment_experience.yaml` | 研判经验：某种现象该往哪查、怎么区分好坏 | 调查途中，以及每次写结论前 |
| `telemetry_field_manual.yaml` | 字段和告警类型是什么意思 | 模型主动查字段时 |
| `org_sop.yaml` | 处置规定、审批要求 | 写处置建议时 |
| `responder_experience.yaml` | 以往处置的经验 | 写处置建议时 |

第一次加的时候，先删掉文件里的 `[]`，再照这个样子写：

```yaml
- id: exp-udm-backup-01        # 编号，全部文件里不能重复，只用英文、数字、点、横线
  title: UDM 备份脚本会成批读用户数据
  summary: 每天 2 点的备份会打包 /opt/udm/export，看有没有传出本机来区分。
  keywords: [备份, udm, export, tar]   # 按它们来找，写记录里会出现的词：程序名、路径、动作
  content: |
    正常备份由 cron 启动，打包后只写到 /backup。
    要核对：是谁启动的、包放在哪、之后有没有 curl、scp 这类往外传的命令。
  updated: "2026-12"
  source: 王工 2026-12 复盘      # 可以不写
```

写错了启动会报错，并说明是哪个文件的第几条。

**补得管不管用**：改完跑一次评测（`eval_cli --name 新名字 --against 上次的名字`）。成绩后面会列出每条知识用在了几题、其中判对几题。
一题都没用上，多半是 `keywords` 和记录里的词对不上。

不要把考题里的主机名、文件名和答案写进来，那样成绩会变好看，但真实告警不会判得更准。
