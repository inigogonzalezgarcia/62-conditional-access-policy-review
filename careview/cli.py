"""Command line: `demo` writes the fictional Adatum Insurance data to sample_data/ and builds the outputs; `review` runs on
your own files."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import report, simulate
from .checks import pl, review, summary
from .model import load

OUTPUTS = ("report.html", "ca-pack.md", "baseline.csv", "policies-review.csv", "exclusions.csv", "uncovered-users.csv", "apps.csv", "findings.csv", "actions.csv")


def run(data: Path, out: Path, title: str | None = None) -> dict:
    d = load(data)
    rv = review(d)
    title = title or f"{d.settings.organisation} · Conditional Access review"
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.html").write_text(report.render_html(d, rv, title), encoding="utf-8")
    (out / "ca-pack.md").write_text(report.pack_md(d, rv, title), encoding="utf-8")
    report.write_csv(out / "baseline.csv", rv.baseline, ["code", "control", "enforced_by", "report_only", "status"])
    report.write_csv(out / "policies-review.csv", rv.policies, ["policy", "state", "users", "excluded", "apps", "clients", "controls", "in_scope", "modified",
                                                               "success", "failure", "report_only_failure", "findings"])
    report.write_csv(out / "exclusions.csv", rv.exclusions, ["policy", "excluded", "members", "stale", "breakglass"])
    report.write_csv(out / "uncovered-users.csv", rv.uncovered, ["user", "type", "admin", "sign_ins", "apps", "countries"])
    report.write_csv(out / "apps.csv", rv.apps, ["app", "sign_ins", "users", "covered", "mfa"])
    report.write_findings(rv, out / "findings.csv")
    report.write_actions(rv, out / "actions.csv")
    return summary(d, rv)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="careview", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    dm = sub.add_parser("demo", help="write the fictional data to sample_data/ and build the outputs")
    dm.add_argument("--data", type=Path, default=Path("sample_data"))
    dm.add_argument("--out", type=Path, default=Path("output"))
    rv = sub.add_parser("review", help="build the outputs from your own files")
    rv.add_argument("data", type=Path, help="folder with policies.csv, signins.csv and optionally users.csv, groups.csv and locations.csv")
    rv.add_argument("--out", type=Path, default=Path("output"))
    rv.add_argument("--title", help="title of the report and the pack")
    a = p.parse_args(argv)
    try:
        if a.cmd == "demo":
            simulate.write(a.data)
            sm = run(a.data, a.out)
        else:
            sm = run(a.data, a.out, a.title)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"{sm['status']}: {sm['score']} % of sign-ins under an enforced policy, {sm['mfa']} % with MFA, {pl(sm['policies'], 'policy', 'policies')} "
          f"({sm['enabled']} enabled, {sm['report_only']} report-only), {pl(sm['baseline_missing'], 'baseline control')} missing, "
          f"{pl(sm['uncovered_users'], 'user')} with no policy, {sm['red']} red and {sm['amber']} amber findings, {pl(sm['decisions'], 'decision')}")
    print(f"outputs in {a.out}/: {', '.join(OUTPUTS)}")
    return 0
