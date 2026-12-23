"""把一道题写成人和模型都能直接读的文字。笔试用它当试卷，内网重演时用它当步骤单。"""

from __future__ import annotations

from .model import CATEGORIES, Fact, PortableCase

_FILE = {"create": "创建", "write": "改写", "rename": "改名为", "delete": "删除"}
_SERVICE = {"define": "写入服务定义", "enable": "设为开机自启", "start": "启动服务", "stop": "停止服务"}


def describe(fact: Fact, processes: dict[str, str]) -> str:
    d, subject = fact.detail, fact.subject
    parent = processes.get(d.get("by", ""))
    actor = f"，由进程 {parent} 执行" if parent else ""
    if fact.kind == "run":
        who = f"用户 {d['as']} " if d.get("as") else ""
        rights = f"以 {d['euid']} 权限" if d.get("euid") and d.get("euid") != d.get("as") else ""
        line = f"{who}{rights}运行 {subject}"
        if d.get("program"):
            line += f"（实际程序 {d['program']}）"
        if d.get("id"):
            line += f"，进程 {processes[d['id']]}"
        return line + (f"，由进程 {parent} 启动" if parent else "")
    if fact.kind == "file":
        if d["did"] == "rename":
            return f"{d.get('from', '某文件')} 改名为 {subject}{actor}"
        return f"{_FILE[d['did']]}文件 {subject}{actor}" + (f"，sha256={d['sha']}" if d.get("sha") else "")
    if fact.kind == "content":
        return f"读到 {subject} 的内容：\n    " + d["text"].rstrip().replace("\n", "\n    ")
    if fact.kind == "attrs":
        values = [f"属主 {d['owner']}" if d.get("owner") else "", f"权限 {d['mode']}" if d.get("mode") else "",
                  f"修改时间 {d['modified']}" if d.get("modified") else ""]
        return f"{subject} 的属性：{'，'.join(value for value in values if value)}"
    if fact.kind == "connect":
        every = f"，每 {d['every']} 一次" if d.get("every") else ""
        return f"连接 {subject}{actor}，共 {d.get('times', 1)} 次{every}"
    if fact.kind == "service":
        return f"{_SERVICE[d['did']]} {subject}" + (f"，运行 {d['runs']}" if d.get("runs") else "")
    if fact.kind == "login":
        result = "成功" if d["result"] == "success" else "失败"
        return f"账号 {subject} 从 {d.get('from', '未知地址')} 登录{result}" + (f"（{d['how']}）" if d.get("how") else "")
    if fact.kind == "package":
        owner = "不属于任何软件包" if subject == "none" else f"属于软件包 {subject}"
        signed = {True: "，签名有效", False: "，没有有效签名"}.get(d.get("signed"), "")
        return f"{d['of']} {owner}{signed}"
    return f"{subject}：{d['says'].rstrip()}"


def process_labels(facts: list[Fact]) -> dict[str, str]:
    """进程代号换成看不出含义的编号，避免代号泄露答案。"""

    names = [fact.detail["id"] for fact in facts if fact.kind == "run" and fact.detail.get("id")]
    return {name: f"P{index}" for index, name in enumerate(names, start=1)}


def tell(case: PortableCase) -> str:
    """告警加全部可见事实，不含答案、题目名称和出题说明。"""

    labels = process_labels(case.facts)
    have = "、".join(name for name in CATEGORIES if name not in case.missing)
    lines = [
        "## 告警",
        f"主机 {case.host} 上发现未知文件 {case.target.path}（类型 {case.target.type}，sha256={case.target.sha256}），"
        f"告警时间 {case.alert_at:%Y-%m-%d %H:%M:%S}。",
        "",
        "## 数据范围",
        f"已接入：{have}。" + (f"没有接入：{'、'.join(case.missing)}。" if case.missing else "")
        + "已接入的数据也可能漏采。",
        "",
        "## 这台主机上的记录",
        *(f"- {fact.at:%m-%d %H:%M:%S} [{fact.category}] {describe(fact, labels)}" for fact in case.facts),
    ]
    return "\n".join(lines)
