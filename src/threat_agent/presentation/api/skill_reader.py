"""Server-rendered reader for registered investigation skills."""

from html import escape
from urllib.parse import urlencode

from markdown_it import MarkdownIt


_MARKDOWN = MarkdownIt("commonmark", {"html": False}).enable("table")
_STYLE = """<style>
.skill-index a{display:grid;grid-template-columns:1fr auto;gap:6px 20px;padding:16px;color:inherit;overflow-wrap:anywhere}
.skill-index a+a{border-top:1px solid var(--line)}.skill-index a:hover{background:#edf7f5}
.skill-index strong{font-size:16px}.skill-index span{grid-column:1;color:var(--muted)}
.skill-index a::after{content:"›";grid-column:2;grid-row:1/3;align-self:center;color:#0f766e}
.skill-back{display:inline-block;margin-bottom:12px}
.skill-document{min-width:0;padding:clamp(16px,3vw,36px);overflow-wrap:anywhere}
.skill-document>header,.skill-text,.skill-source{max-width:84ch;margin-inline:auto}
.skill-document header{border-bottom:1px solid var(--line);padding-bottom:14px}
.skill-document header h2{font-size:23px;margin:0 0 6px}
.skill-document header small,.skill-source{color:var(--muted)}
.skill-text{line-height:1.8;font-size:14px}.skill-text h2{font-size:18px;margin:22px 0 8px}
.skill-text h3{font-size:15px}.skill-text li{margin:5px 0}.skill-text ol,.skill-text ul{padding-left:1.65em}
.skill-text code{background:#f1f5f4;padding:.1em .25em;border-radius:3px}
.skill-text pre,.skill-text table{overflow-x:auto;max-width:100%}.skill-text img{max-width:100%}
.skill-source{margin-top:24px;border-top:1px solid var(--line);padding-top:12px}.skill-source summary{cursor:pointer}
</style>"""


def reader(skills: list[dict], selected: str | None) -> str:
    if not skills:
        return "<section class='card'>暂无已注册的调查技能</section>"
    effective_selected = selected or (skills[0]["name"] if len(skills) == 1 else None)
    show_back = len(skills) > 1 or selected is not None
    links = []
    for skill in skills:
        tokens = _MARKDOWN.parse(skill.get("body") or "")
        name = skill["name"]
        title = name
        if tokens and tokens[0].type == "heading_open" and tokens[0].tag == "h1":
            title = tokens[1].content
            tokens = tokens[3:]
        summary = escape(skill.get("description") or "")
        if name != effective_selected:
            href = "?" + escape(urlencode({"skill": name}))
            links.append(f'<a href="{href}"><strong>{escape(title)}</strong><span>{summary}</span></a>')
            continue
        identifier = f"<small>{escape(name)}</small>" if title != name else ""
        refs = " · ".join(escape(ref) for ref in skill.get("references", []))
        body = _MARKDOWN.renderer.render(tokens, _MARKDOWN.options, {})
        article = (
            f"<article class='card skill-document'><header><h2>{escape(title)}</h2>"
            f"{identifier}<p>{summary}</p></header><div class='skill-text'>{body}</div>"
            "<details class='skill-source'><summary>技能来源与加载方式</summary>"
            f"<p>{escape(skill.get('relative_path') or '')}</p>"
            + (f"<p>参考文档：{refs}</p>" if refs else "")
            + "<p>Agent 在研判时按需调用 <code>load_skill</code> 读取正文，"
              "加载记录可在案件运行页查看。</p></details></article>"
        )
        back = "<a class='skill-back' href='/workbench/skills'>← 返回技能总览</a>" if show_back else ""
        return _STYLE + back + article
    return _STYLE + "<nav class='card skill-index' aria-label='调查技能目录'>" + "".join(links) + "</nav>"
