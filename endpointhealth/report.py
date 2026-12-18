"""Text, JSON, CSV and HTML output."""

from __future__ import annotations

import csv
import io
import json
import re
from collections import OrderedDict
from html import escape

from . import __version__
from .checks import AREAS, FAIL, INFO, PASS, RANK, UNKNOWN, VERDICT, WARN, Result, counts, overall
from .facts import parse_iso

# Checks whose titles include a disk name get one shared name in summaries.
GROUP_TITLES = {
    "STG-01": "Low disk space",
    "STG-02": "Running out of inodes",
    "UPD-01": "Updates not installed",
    "AV-01": "Antivirus off or out of date",
}
FIX_LABEL = '<b class="m-only">Fix: </b>'
NO_FIX = '<span class="cell-none">–</span>'
SYMBOL = {PASS: "OK", INFO: "Info", UNKNOWN: "?", WARN: "Warn", FAIL: "Fail"}


class Host:
    """One machine's facts and the findings worked out from them."""

    def __init__(self, facts: dict, results: list[Result], source: str | None = None):
        self.facts = facts
        self.results = results
        self.source = source

    @property
    def name(self) -> str:
        return self.facts["host"].get("hostname") or "unknown host"

    @property
    def overall(self) -> str:
        return overall(self.results)

    @property
    def counts(self) -> dict:
        return counts(self.results)

    def area_status(self, area: str) -> str | None:
        statuses = [r.status for r in self.results if r.area == area]
        return max(statuses, key=RANK.get) if statuses else None

    def problems(self) -> list[Result]:
        return sorted((r for r in self.results if r.status != PASS), key=lambda r: -RANK[r.status])


# --- JSON -----------------------------------------------------------------

def to_json(host: Host) -> str:
    doc = {
        "tool": "endpoint-health",
        "version": __version__,
        "overall": host.overall,
        "counts": host.counts,
        "results": [r.to_dict() for r in host.results],
        "facts": host.facts,
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def read_facts(text: str) -> dict:
    """Facts from a saved report. Findings are always recomputed."""
    doc = json.loads(text)
    facts = doc.get("facts", doc)
    if not isinstance(facts, dict) or "host" not in facts:
        raise ValueError("not an endpoint-health report")
    return facts


# --- text -----------------------------------------------------------------

COLOURS = {FAIL: "\033[31m", WARN: "\033[33m", UNKNOWN: "\033[90m", INFO: "\033[36m", PASS: "\033[32m"}


def to_text(host: Host, colour: bool = False, show_passed: bool = False) -> str:
    def paint(status: str, text: str) -> str:
        return f"{COLOURS[status]}{text}\033[0m" if colour else text

    h = host.facts["host"]
    lines = [
        f"{host.name}  {h.get('os') or ''}".rstrip(),
        f"Checked {h.get('collected_at')}  ·  " + paint(host.overall, VERDICT[host.overall]),
        "",
    ]
    shown = host.results if show_passed else host.problems()
    for r in sorted(shown, key=lambda r: -RANK[r.status]):
        lines.append(f"{paint(r.status, SYMBOL[r.status].upper().ljust(7))} {r.id:<7} {r.title}")
        lines.append(f"{'':16}{r.detail}")
        if r.fix:
            lines.append(f"{'':16}Fix: {r.fix}")
    c = host.counts
    if not shown:
        lines.append("Nothing to fix.")
    lines += ["", f"{c[FAIL]} failed, {c[WARN]} warnings, {c[UNKNOWN]} unknown, {c[PASS]} passed."]
    for e in host.facts.get("errors", []):
        lines.append(f"Couldn't collect {e.get('collector')}: {e.get('message')}")
    return "\n".join(lines) + "\n"


# --- CSV ------------------------------------------------------------------

def to_csv(hosts: list[Host]) -> str:
    areas = _areas(hosts)
    buf = io.StringIO()
    # "\n" here; text-mode writes add "\r" on Windows. csv's default "\r\n"
    # would come out as "\r\r\n" there, a blank line after every row.
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["host", "os", "collected_at", "overall", "fail", "warn", "unknown", *areas])
    for host in hosts:
        c = host.counts
        writer.writerow([
            host.name, host.facts["host"].get("os"), host.facts["host"].get("collected_at"),
            host.overall, c[FAIL], c[WARN], c[UNKNOWN],
            *[host.area_status(a) or "" for a in areas],
        ])
    return buf.getvalue()


def _areas(hosts: list[Host]) -> list[str]:
    present = {r.area for h in hosts for r in h.results}
    return [a for a in AREAS if a in present]


# --- summaries --------------------------------------------------------------

def common_problems(hosts: list[Host]) -> list[dict]:
    """Each warn/fail finding with the machines that have it, worst first."""
    groups: "OrderedDict[str, dict]" = OrderedDict()
    for host in hosts:
        for r in host.results:
            if r.status not in (WARN, FAIL):
                continue
            g = groups.setdefault(r.id, {"id": r.id, "title": GROUP_TITLES.get(r.id, r.title),
                                         "status": r.status, "hosts": []})
            if RANK[r.status] > RANK[g["status"]]:
                g["status"] = r.status
            if host.name not in g["hosts"]:
                g["hosts"].append(host.name)
    return sorted(groups.values(), key=lambda g: (-RANK[g["status"]], -len(g["hosts"]), g["id"]))


# --- HTML -----------------------------------------------------------------

CSS = """
:root{--ink:#1b2430;--muted:#5b6675;--line:#dfe3e8;--band:#f4f6f8;
--fail:#b42318;--warn:#9a4a00;--unknown:#475467;--info:#175cd3;--pass:#067647}
*{box-sizing:border-box}
body{margin:0;font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:var(--band)}
main{max-width:1060px;margin:0 auto;padding:40px 24px 64px}
h1{font-size:28px;margin:0 0 6px;letter-spacing:-.01em}
h2{font-size:21px;margin:0}
h3{font-size:16px;margin:28px 0 10px}
p{margin:0 0 12px}
.lede{color:var(--muted);margin-bottom:28px}
a{color:var(--info)}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);table-layout:fixed}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{font-size:12px;font-weight:600;color:var(--muted);background:#fafbfc}
tr:last-child td{border-bottom:0}
.badge{display:inline-block;min-width:44px;text-align:center;font-size:12px;font-weight:600;color:#fff;
 border-radius:4px;padding:2px 8px;line-height:1.5}
.s-fail{background:var(--fail)}.s-warn{background:var(--warn)}.s-unknown{background:var(--unknown)}
.s-info{background:var(--info)}.s-pass{background:var(--pass)}
.cell-none{color:var(--muted)}
.matrix td,.matrix th{text-align:center;padding:9px 4px}
.matrix th{overflow-wrap:normal;font-size:11px}
.matrix td:first-child,.matrix th:first-child{text-align:left;padding-left:12px}
.host{background:#fff;border:1px solid var(--line);border-radius:6px;padding:22px 22px 10px;margin-top:28px}
.host-head{display:flex;flex-wrap:wrap;gap:8px 14px;align-items:baseline;margin-bottom:4px}
.meta{color:var(--muted);font-size:13px;margin-bottom:16px}
.host table{border-left:0;border-right:0}
.title{font-weight:600;display:block}
.fix{display:block;margin-top:4px;color:var(--muted)}
.fix b{color:var(--ink);font-weight:600}
.id{display:block;font:12px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--muted);margin-top:4px}
details{margin:14px 0}
summary{cursor:pointer;color:var(--muted)}
ul.passed{margin:10px 0 0;padding-left:20px;color:var(--muted)}
.errors{font-size:13px;color:var(--muted)}
.m-only{display:none}
footer{margin-top:32px;color:var(--muted);font-size:13px}
@media (max-width:720px){
 main{padding:24px 14px 48px}
 .problems colgroup,.problems thead,.common colgroup,.common thead{display:none}
 .problems td{display:block;border:0;padding:4px 12px}
 .problems tr,.common tr{display:block;border-bottom:1px solid var(--line);padding:8px 0}
 .m-only{display:inline}
 .common td{display:inline;border:0;padding:0 0 0 12px}
 .common td:nth-child(2){font-weight:600;padding-left:6px}
 .common td:nth-child(3){display:block;padding-top:4px;color:var(--muted)}
 .common td:nth-child(4){display:block;padding-top:2px}
 .matrix{display:block;overflow-x:auto}
}
"""


def _badge(status: str | None) -> str:
    if status is None:
        return '<span class="cell-none" aria-label="not checked">–</span>'
    label = VERDICT.get(status, SYMBOL[status]) if status in (PASS, WARN, FAIL) else SYMBOL[status]
    return f'<span class="badge s-{status}">{escape(label)}</span>'


def _cell(status: str | None) -> str:
    if status is None:
        return '<span class="cell-none" aria-label="not checked">–</span>'
    return f'<span class="badge s-{status}">{SYMBOL[status]}</span>'


def _slug(name: str, used: set) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "host"
    slug, n = base, 2
    while slug in used:
        slug, n = f"{base}-{n}", n + 1
    used.add(slug)
    return slug


def _when(text: str | None) -> str:
    dt = parse_iso(text)
    return dt.strftime("%d %b %Y, %H:%M UTC") if dt else "unknown time"


def _host_section(host: Host, anchor: str, standalone: bool) -> str:
    h = host.facts["host"]
    c = host.counts
    out = [f'<section class="host" id="{anchor}">']
    out.append('<div class="host-head">')
    out.append(f"<h2>{escape(host.name)}</h2>{_badge(host.overall)}")
    out.append("</div>")
    meta = [escape(h.get("os") or "Unknown OS"), f"checked {_when(h.get('collected_at'))}"]
    if h.get("is_admin") is False:
        meta.append("run without administrator rights")
    if host.source and not standalone:
        meta.append(f"from {escape(host.source)}")
    out.append(f'<p class="meta">{" · ".join(meta)}</p>')

    problems = host.problems()
    if problems:
        out.append('<table class="problems"><colgroup><col style="width:110px"><col><col style="width:38%"></colgroup>')
        out.append("<thead><tr><th>Status</th><th>What we found</th><th>How to fix it</th></tr></thead><tbody>")
        for r in problems:
            fix_cell = (FIX_LABEL + escape(r.fix)) if r.fix else NO_FIX
            out.append(
                f"<tr><td>{_cell(r.status)}<span class=\"id\">{escape(r.id)}</span></td>"
                f"<td><span class=\"title\">{escape(r.title)}</span>{escape(r.detail)}</td>"
                f"<td>{fix_cell}</td></tr>"
            )
        out.append("</tbody></table>")
    else:
        out.append("<p>Nothing needs fixing.</p>")

    passed = [r for r in host.results if r.status == PASS]
    if passed:
        out.append(f"<details><summary>{c[PASS]} check{'s' if c[PASS] != 1 else ''} passed</summary><ul class=\"passed\">")
        for r in passed:
            out.append(f"<li><b>{escape(r.title)}</b>: {escape(r.detail)}</li>")
        out.append("</ul></details>")

    errors = host.facts.get("errors") or []
    if errors:
        out.append('<details class="errors"><summary>Some facts couldn\'t be collected</summary><ul>')
        for e in errors:
            out.append(f"<li>{escape(str(e.get('collector')))}: {escape(str(e.get('message')))}</li>")
        out.append("</ul></details>")
    out.append("</section>")
    return "\n".join(out)


def to_html(hosts: list[Host], title: str | None = None) -> str:
    standalone = len(hosts) == 1
    order = sorted(hosts, key=lambda h: (-RANK[h.overall], h.name.lower()))
    used: set = set()
    anchors = {id(h): _slug(h.name, used) for h in order}
    page_title = title or (f"Endpoint health: {hosts[0].name}" if standalone else "Endpoint health report")

    body = [f"<h1>{escape(page_title)}</h1>"]
    if standalone:
        body.append('<p class="lede">Checked against the endpoint-health baseline.</p>')
    else:
        tally = {s: sum(1 for h in hosts if h.overall == s) for s in (FAIL, WARN, PASS)}
        parts = [f"{tally[FAIL]} at risk",
                 f"{tally[WARN]} {'needs' if tally[WARN] == 1 else 'need'} attention",
                 f"{tally[PASS]} healthy"]
        body.append(f'<p class="lede">{len(hosts)} machines checked: {", ".join(parts)}.</p>')

        common = common_problems(hosts)
        if common:
            body.append("<h3>Most common problems</h3>")
            body.append('<table class="common"><colgroup><col style="width:110px"><col style="width:34%"><col style="width:110px"><col></colgroup>')
            body.append("<thead><tr><th>Worst</th><th>Problem</th><th>Machines</th><th>Which</th></tr></thead><tbody>")
            for g in common:
                links = ", ".join(
                    f'<a href="#{anchors[id(h)]}">{escape(h.name)}</a>' for h in order if h.name in g["hosts"]
                )
                body.append(
                    f"<tr><td>{_cell(g['status'])}</td><td>{escape(g['title'])}</td>"
                    f"<td>{len(g['hosts'])} of {len(hosts)}<span class=\"m-only\"> machines</span></td><td>{links}</td></tr>"
                )
            body.append("</tbody></table>")

        areas = _areas(hosts)
        body.append("<h3>Every machine at a glance</h3>")
        body.append('<table class="matrix"><thead><tr><th style="width:170px">Machine</th>'
                    + "".join(f"<th>{escape(a)}</th>" for a in areas) + "</tr></thead><tbody>")
        for h in order:
            cells = "".join(f"<td>{_cell(h.area_status(a))}</td>" for a in areas)
            body.append(f'<tr><td><a href="#{anchors[id(h)]}">{escape(h.name)}</a></td>{cells}</tr>')
        body.append("</tbody></table>")

    for h in order:
        body.append(_host_section(h, anchors[id(h)], standalone))

    body.append(f"<footer>Made with endpoint-health {escape(__version__)}. "
                "OK means the check passed, ? means it couldn't be read, – means it doesn't apply.</footer>")

    return (
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n"
        f"<title>{escape(page_title)}</title>\n<style>{CSS}</style></head>\n"
        "<body><main>\n" + "\n".join(body) + "\n</main></body></html>\n"
    )
