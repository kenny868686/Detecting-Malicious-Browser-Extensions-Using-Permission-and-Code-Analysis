"""Render the saved assessment using escaped text, local CSS and fragment links."""

from html import escape


def h(value):
    # JSON can represent unpaired surrogates. Display their escapes in UTF-8 HTML.
    return escape(str(value).encode("utf-8", "backslashreplace").decode("utf-8"))


CSS = """
*{box-sizing:border-box}
body{margin:0;background:#f1f5f6;color:#172f40;font:16px/1.55 system-ui,sans-serif}
main{max-width:1000px;margin:auto;padding:32px 22px 64px}
header,section{background:white;border:1px solid #d5e1e5;border-radius:14px;margin:0 0 18px}
header{background:#102e42;color:#fff;padding:28px 32px;border:0}
section{padding:24px 30px}
.hero,.row{display:flex;align-items:center;justify-content:space-between;gap:18px}
.hero{padding:20px 0}.hero>div:first-child{min-width:0}
h1,h2,p{margin:0;overflow-wrap:anywhere}h1{font-size:30px;line-height:1.2}
h2{font-size:20px;margin-bottom:12px}header p{color:#c8dfe7;margin-top:6px}
small{font-size:12px;letter-spacing:.12em;font-weight:700;text-transform:uppercase;color:#90e4d6}
.score{font-size:38px;line-height:1.25;font-weight:700;white-space:nowrap}
.score span{font-size:18px;color:#b9d5df}.row{border-top:1px solid #375368;padding-top:14px}
.row b{color:#acecdb}.notice{background:#fff6dc;color:#62470b;padding:12px 16px;border-radius:8px;margin-top:16px}
table{border-collapse:collapse;width:100%;font-size:14px;text-align:left}
th,td{border-bottom:1px solid #dce5e8;padding:13px 8px;vertical-align:top}
th{color:#475e6c;font-size:12px;text-transform:uppercase;letter-spacing:.05em}
td:last-child,th:last-child{text-align:right}
code,.points,a{font:600 14px/1.55 ui-monospace,monospace;overflow-wrap:anywhere}
a{color:#006959;text-underline-offset:3px}td span,.muted{display:block;color:#526879;font-size:13px}
.points{font-size:18px;color:#006959}.empty{color:#526879}
article{border-top:1px solid #dce5e8;padding:14px 6px;scroll-margin:18px;overflow-wrap:anywhere}
article:target{background:#e5f8f0}article b{color:#006959;margin-right:10px}
pre{margin:8px 0 0;padding:10px 14px;background:#eef4f6;white-space:pre-wrap;overflow-wrap:anywhere;border-radius:6px}
ul{padding-left:20px;overflow-wrap:anywhere}footer{color:#475e6c;font-size:13px;text-align:center}
@media(max-width:660px){main{padding:10px}section,header{padding:16px}.row,.hero{display:block}
h1{font-size:24px}.score{margin-top:10px}thead{display:none}tbody,tr,td{display:block}
tr{padding:10px 0;border-bottom:1px solid #dce5e8}td{padding:3px 0;border:0}td:last-child{text-align:left}}
@media print{main{padding:0}body{background:white}header{background:white;border:1px solid #bbcbd3}
header,header p,header small,.score span,.row b{color:#152e40}section{padding:12px 16px}
tr,article,header{break-inside:avoid}h2{break-after:avoid}}
"""


def source_label(source):
    if "field" in source:
        return h(source["field"])
    return f'{h(source["file"])}:{h(source["line"])}:{h(source["byte_column"])}'


def render(report):
    assessment = report["assessment"]
    sources = {item["id"]: item for item in assessment["evidence"]}
    manifest = report["manifest"]
    total = assessment["total"]
    if total is None:
        score = "Withheld"
        note = f'Partial evidence only · {h(assessment["subtotal"])} observed points'
    else:
        score = f'{h(total)} <span>/ {h(assessment["maximum"])}</span>'
        note = "Review points"
    parsed = sum(s["status"] == "parsed" for s in report["scripts"])
    rows = []
    for w in assessment["warnings"]:
        links = "<br>".join(f'<a href="#{h(ref)}">{h(ref)}</a> {source_label(sources[ref])}'
                            for ref in w["evidence"])
        points = f'+{h(w["points"])}'
        if "covered_by" in w:
            points = f'0<span>Covered by {h(w["covered_by"])}</span>'
        rows.append(f'''<tr><td><code>{h(w["rule"])}</code><span>{h(w["access"])}</span></td>
<td>{h(w["reason"])}<span>{h(w["limitation"])}</span></td>
<td>{links}</td><td class="points">{points}</td></tr>''')
    table = (f'''<table><thead><tr><th>Rule</th><th>Reason and limitation</th>
<th>Evidence</th><th>Points</th></tr></thead><tbody>{"".join(rows)}</tbody></table>'''
             if rows else "<p>No rule matched the available evidence.</p>")
    entries = []
    for key, item in sources.items():
        label = source_label(item)
        if "field" in item:
            label = "manifest.json · " + label
            value = item["value"]
        else:
            value = item["excerpt"]
        entries.append(f'''<article id="{h(key)}"><b>{h(key)}</b><code>{label}</code>
<pre>{h(value)}</pre></article>''')
    files = []
    for script in report["scripts"]:
        position = f':{h(script["line"])}' if "line" in script else ""
        reason = script.get("reason", "Parsed")
        files.append(f'<li><code>{h(script["file"])}{position}</code> · {h(reason)}</li>')
    coverage = "<ul>" + "".join(files) + "</ul>" if files else "<p>No scripts supplied.</p>"
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Extension review · {h(manifest["name"])}</title><style>{CSS}</style></head>
<body><main><header><small>Extension review · {h(assessment["ruleset"])}</small>
<div class="hero"><div><h1>{h(manifest["name"])}</h1>
<p>Version {h(manifest["version"])} · Manifest V{h(manifest["manifest_version"])}</p></div>
<div><div class="score">{score}</div><p>{note}</p></div></div>
<div class="row"><b>Coverage · {h(report["status"])}</b>
<div>{parsed} / {len(report["scripts"])} scripts parsed · {len(sources)} evidence items</div></div>
<p class="notice">{h(assessment["guidance"])}</p></header>
<section><h2>Score breakdown</h2>{table}
<p class="muted">Only the highest weight in each family counts. A repeated match adds no points.</p></section>
<section><h2>Script coverage</h2>{coverage}</section>
<section><h2>Source evidence</h2><p class="muted">Script locations use one-based lines and UTF-8 byte columns. Excerpts show up to 160 bytes.</p>
{"".join(entries) or "<p>No matching locations.</p>"}</section>
<footer>Static analysis · No scripts executed · Weights are provisional</footer></main></body></html>'''
