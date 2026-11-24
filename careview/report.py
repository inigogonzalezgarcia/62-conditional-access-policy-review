"""Outputs: report.html (score and tiles, the baseline, decisions, every finding by area, policies, exclusions, sign-ins with
no policy and coverage per app), ca-pack.md (one page for the identity and security review) and the CSVs: baseline,
policies, exclusions, uncovered-users, apps, findings and actions."""
from __future__ import annotations

import csv
import html
from pathlib import Path

from .checks import AREAS, Review, pl, summary
from .model import FILES, Data

e = html.escape


def write_csv(path: Path, rows: list[dict], header: list[str]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=header, lineterminator="\n", extrasaction="ignore")
        w.writeheader()
        w.writerows([{k: ("" if r.get(k) is None else r.get(k)) for k in header} for r in rows])


def _when(x) -> str:
    return "" if not x else f"{x:%a %d %b %Y}"


def write_findings(rv: Review, path: Path) -> None:
    write_csv(path, [{"severity": f.severity, "area": AREAS[f.area], "code": f.code, "subject": f.subject, "finding": f.text, "owner": f.owner,
                      "due": f.due.strftime("%Y-%m-%d") if f.due else "", "action": f.action} for f in rv.findings],
              ["severity", "area", "code", "subject", "finding", "owner", "due", "action"])


def write_actions(rv: Review, path: Path) -> None:
    write_csv(path, [{"ref": f"A{n:03d}", "severity": f.severity, "action": f.action, "subject": f.subject, "owner": f.owner,
                      "due": f.due.strftime("%Y-%m-%d") if f.due else "", "done": ""} for n, f in enumerate(rv.findings, 1)],
              ["ref", "severity", "action", "subject", "owner", "due", "done"])


def _trend(d: Data, rv: Review) -> str:
    p = d.settings.previous_score
    if p is None:
        return ""
    diff = round(rv.score - p, 1)
    return f"{'+' if diff >= 0 else ''}{diff} points on the last review ({p} %)"


def _period(d: Data, rv: Review) -> str:
    return f"{rv.start:%d %b} to {d.settings.review:%d %b %Y}"


def pack_md(d: Data, rv: Review, title: str) -> str:
    sm = summary(d, rv)
    out = [f"# {title}", "", f"Sign-ins {_period(d, rv)} · {sm['policies']} policies ({sm['enabled']} enabled, {sm['report_only']} report-only) · "
           f"{sm['signins']} sign-ins", "",
           f"**Result: {rv.status}** · sign-ins under an enforced policy **{rv.score} %** · with MFA **{rv.mfa_rate} %**"
           + (f" · {_trend(d, rv)}" if _trend(d, rv) else ""), "", "## Baseline", "", "| Control | Enforced by | Report-only | Status |", "|---|---|---|---|"]
    out += [f"| {b['control']} | {b['enforced_by'] or '—'} | {b['report_only'] or '—'} | {b['status']} |" for b in rv.baseline]
    out += ["", "## Decisions", ""]
    out += [f"{n}. **{x['decision']}** — {x['detail']} · {x['owner']} · by {_when(x['due'])}" for n, x in enumerate(rv.decisions, 1)] or ["None this time."]
    out += ["", "## Red findings", ""]
    out += [f"- **{f.code}** · {f.text} → {f.action} · {f.owner}" for f in rv.findings if f.severity == "RED"] or ["None."]
    out += ["", "## Headlines", "",
            f"- {pl(sm['baseline_missing'], 'baseline control')} missing.",
            f"- {pl(sm['uncovered_users'], 'user')} signed in without any enforced policy applying.",
            f"- {sm['red']} red and {sm['amber']} amber findings, {pl(sm['decisions'], 'decision')}.",
            "", "## Policies", "", "| Policy | State | Controls | In scope | Applied | Blocked | Would block (report-only) |", "|---|---|---|---:|---:|---:|---:|"]
    out += [f"| {p['policy']} | {p['state']} | {p['controls']} | {p['in_scope']} | {p['success']} | {p['failure']} | {p['report_only_failure']} |" for p in rv.policies]
    out += ["", "## Sources", ""] + [f"- {FILES[k]} ({k}): {v} rows" for k, v in d.sources.items()]
    out += ["", "## Notes", "", "- The baseline and the limits are this organisation's own policy (settings.json).",
            "- Every finding and action: findings.csv and actions.csv; users with no policy: uncovered-users.csv.", ""]
    return "\n".join(out)


CSS = """
:root{--bg:#f2eee6;--card:#fbf8f3;--ink:#0e1a24;--muted:#5d6670;--line:#e2dccf;--ok:#1e7a4c;--warn:#a46200;--bad:#b42318;--track:#e8e2d6;--hol:#efe3cf}
@media (prefers-color-scheme:dark){:root{--bg:#0e1a24;--card:#142331;--ink:#f2eee6;--muted:#a9b3bb;--line:#24364a;--ok:#4cc38a;
--warn:#f0a83a;--bad:#f2685c;--track:#2b333b;--hol:#2a3442}}
*{box-sizing:border-box}body{border-top:4px solid #c4672b}h1{font-weight:800;letter-spacing:-.025em;text-transform:uppercase;line-height:1.05}h1::before{content:"IGG · IT Ops toolkit";display:block;font:600 11px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.14em;text-transform:uppercase;color:#c4672b;margin-bottom:10px}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1100px;margin:0 auto;padding:28px 18px 60px}h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:34px 0 12px}
.muted{color:var(--muted)}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:20px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}.tile b{display:block;font-size:24px}
.overall{display:inline-block;margin-top:14px;padding:6px 14px;border-radius:99px;font-weight:700;border:2px solid currentColor}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}tr:last-child td{border-bottom:0}.wrap{overflow-x:auto}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.pill{display:inline-block;white-space:nowrap;padding:1px 8px;border-radius:99px;font-size:12px;font-weight:600;border:1px solid currentColor}
.red{color:var(--bad)}.amber{color:var(--warn)}.green{color:var(--ok)}td.fix{font-size:13px;color:var(--muted);min-width:200px;max-width:340px}
.bar{display:inline-block;width:90px;height:8px;border-radius:4px;background:var(--track);vertical-align:middle;margin-right:8px;overflow:hidden}
.bar i{display:block;height:100%}.brk{overflow-wrap:anywhere;word-break:break-word}footer{margin-top:40px;font-size:13px}
"""


def _pill(x: str) -> str:
    return f"<span class='pill {x.lower()}'>{e(x)}</span>"


def _table(head: list[str], rows: list[str], empty: str = "Nothing to show.") -> str:
    if not rows:
        rows = [f"<tr><td colspan='{len(head)}'>{e(empty)}</td></tr>"]
    return "<div class='wrap'><table><tr>" + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr>" + "".join(rows) + "</table></div>"


def _bar(score: float, s) -> str:
    cls = "ok" if score >= s.score_amber else "warn" if score >= s.score_red else "bad"
    return f"<span class='bar'><i style='width:{max(0, min(100, score)):.0f}%;background:var(--{cls})'></i></span>{score} %"


def render_html(d: Data, rv: Review, title: str) -> str:
    s, sm = d.settings, summary(d, rv)
    h = ["<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>{e(title)}</title><style>{CSS}</style></head><body><main>",
         f"<h1>{e(title)}</h1><p class='muted'>Sign-ins {e(_period(d, rv))} · " + ", ".join(f"{FILES[k]} ({v})" for k, v in d.sources.items()) + "</p>",
         f"<span class='overall {rv.status.lower()}'>{rv.status} · {rv.score} % of sign-ins under an enforced policy</span>"
         + (f" <span class='muted'>{e(_trend(d, rv))}</span>" if _trend(d, rv) else ""), "<div class='tiles'>"]
    tiles = [("Under a policy", f"{rv.score} %"), ("With MFA", f"{rv.mfa_rate} %"), ("Enabled policies", f"{sm['enabled']} of {sm['policies']}"),
             ("Baseline missing", sm["baseline_missing"]), ("Users with no policy", sm["uncovered_users"]), ("Red findings", sm["red"]),
             ("Amber findings", sm["amber"]), ("Decisions", sm["decisions"])]
    h += [f"<div class='tile'><span class='muted'>{e(k)}</span><b>{e(str(v))}</b></div>" for k, v in tiles] + ["</div>"]
    h.append("<h2>Baseline</h2>")
    h.append(_table(["Control", "Enforced by", "Report-only", "Status"], [f"<tr><td><b>{e(b['control'])}</b></td><td>{e(b['enforced_by'] or '—')}</td>"
                    f"<td>{e(b['report_only'] or '—')}</td><td>{("<span class='pill green'>OK</span>" if b['status'] == 'ok' else "<span class='pill red'>MISSING</span>")}</td></tr>" for b in rv.baseline]))
    h.append("<h2>Decisions</h2>")
    h.append(_table(["Decision", "Detail", "Owner", "Due"], [f"<tr><td><b>{e(x['decision'])}</b></td><td class='brk'>{e(x['detail'])}</td>"
                    f"<td>{e(x['owner'])}</td><td class='num'>{e(_when(x['due']))}</td></tr>" for x in rv.decisions], "No decisions this time."))
    for area, label in AREAS.items():
        fs = [f for f in rv.findings if f.area == area]
        h.append(f"<h2>{e(label)} <span class='muted'>({len(fs)})</span></h2>")
        h.append(_table(["", "Code", "Finding", "Action", "Owner", "Due"], [f"<tr><td>{_pill(f.severity)}</td><td>{e(f.code)}</td>"
                        f"<td class='brk'>{e(f.text)}</td><td class='fix'>{e(f.action)}</td><td>{e(f.owner)}</td><td class='num'>{e(_when(f.due))}</td></tr>"
                        for f in fs], "Nothing to report."))
    h.append("<h2>Policies</h2>")
    h.append(_table(["Policy", "State", "Users", "Excluded", "Apps", "Controls", "In scope", "Applied", "Blocked", "Would block"],
                    [f"<tr><td class='brk'><b>{e(p['policy'])}</b></td><td>{e(p['state'])}</td><td class='brk'>{e(p['users'])}</td><td class='brk'>{e(p['excluded'])}</td>"
                     f"<td class='brk'>{e(p['apps'])}</td><td class='brk'>{e(p['controls'])}</td><td class='num'>{p['in_scope']}</td><td class='num'>{p['success']}</td>"
                     f"<td class='num'>{p['failure']}</td><td class='num'>{p['report_only_failure']}</td></tr>" for p in rv.policies]))
    h.append("<h2>Exclusions</h2>")
    h.append(_table(["Policy", "Excluded", "Accounts", "Stale", "Break-glass"], [f"<tr><td>{e(x['policy'])}</td><td class='brk'>{e(x['excluded'])}</td>"
                    f"<td class='num'>{x['members']}</td><td class='num'>{x['stale']}</td><td class='num'>{x['breakglass']}</td></tr>" for x in rv.exclusions], "No exclusions."))
    h.append("<h2>Sign-ins that no enforced policy touched</h2>")
    h.append(_table(["User", "Type", "Admin", "Sign-ins", "Apps", "Countries"], [f"<tr><td class='brk'>{e(u['user'])}</td><td>{e(u['type'])}</td><td>{e(u['admin'])}</td>"
                    f"<td class='num'>{u['sign_ins']}</td><td class='brk'>{e(u['apps'])}</td><td>{e(u['countries'])}</td></tr>" for u in rv.uncovered], "Every sign-in went through a policy."))
    h.append("<h2>Coverage per app</h2>")
    h.append(_table(["App", "Sign-ins", "Users", "Under a policy", "With MFA"], [f"<tr><td>{e(a['app'])}</td><td class='num'>{a['sign_ins']}</td><td class='num'>{a['users']}</td>"
                    f"<td>{_bar(a['covered'], s)}</td><td class='num'>{a['mfa']} %</td></tr>" for a in rv.apps]))
    h.append("<footer class='muted'>Under a policy: successful interactive sign-ins, break-glass accounts left out, where at least one enabled policy applied "
             "and was satisfied. Report-only results are counted apart. The baseline and the limits are this organisation's own policy (settings.json)."
             "</footer></main></body></html>")
    return "\n".join(h)
