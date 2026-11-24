import csv
import hashlib
import json
from datetime import datetime
from pathlib import Path

from careview import simulate
from careview.checks import review
from careview.cli import OUTPUTS, run
from careview.model import Location, is_legacy, load, state

PH = ["Policy", "State", "IncludeUsers", "ExcludeUsers", "IncludeApps", "ExcludeApps", "ClientApps", "IncludeLocations", "ExcludeLocations",
      "Grant", "Operator", "AuthStrength", "Created", "Modified"]
SH = ["Time", "User", "App", "ClientApp", "Interactive", "Country", "IP", "Status", "CAStatus", "Auth", "Policies"]
UH = ["User", "Type", "Enabled", "Roles", "LastSignIn", "BreakGlass"]

MFA = ["MFA all", "enabled", "All", "bg@x.example", "All", "", "all", "", "", "mfa", "OR", "", "2026-01-01", "2026-06-01"]
LEG = ["Block legacy", "enabled", "All", "bg@x.example", "All", "", "exchangeActiveSync;other", "", "", "block", "OR", "", "2026-01-01", "2026-06-01"]
ADM = ["Admins", "enabled", "role:Global Administrator", "bg@x.example", "All", "", "all", "", "", "", "OR", "Phishing-resistant MFA", "2026-01-01", "2026-06-01"]
USERS = [["ann@x.example", "Member", "yes", "", "2026-11-20", "no"], ["bob@x.example", "Member", "yes", "Global Administrator", "2026-11-20", "no"],
         ["gus@x.example", "Guest", "yes", "", "2026-11-20", "no"], ["bg@x.example", "Member", "yes", "Global Administrator", "", "yes"]]


def si(user, ca="success", auth="multiFactorAuthentication", client="Browser", app="Office 365 Exchange Online", ip="198.51.100.7", pol="MFA all=success",
       t="2026-11-20 10:00:00", status="success"):
    return [t, user, app, client, "yes", "ES", ip, status, ca, auth, pol]


def good_week():
    return [si(u) for u in ("ann@x.example", "bob@x.example", "gus@x.example")]


def write(folder: Path, policies, signins, users=USERS, groups=None, locations=None, settings=None) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    for name, header, rows in (("policies.csv", PH, policies), ("signins.csv", SH, signins), ("users.csv", UH, users),
                               ("groups.csv", ["Group", "Member"], groups or []), ("locations.csv", ["Location", "Trusted", "Ranges", "Countries"], locations or [])):
        with (folder / name).open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            w.writerows(rows)
    (folder / "settings.json").write_text(json.dumps({"organisation": "Test", "review": "2026-11-24 09:00:00", **(settings or {})}))
    return folder


def codes(folder):
    d = load(folder)
    rv = review(d)
    return d, rv, {f.code for f in rv.findings}


def test_parsers():
    assert state("enabledForReportingButNotEnforced") == "report-only" and state("Enabled") == "enabled" and state("off") == "disabled"
    assert is_legacy("Authenticated SMTP") and is_legacy("IMAP4") and is_legacy("Exchange ActiveSync") and not is_legacy("Browser")
    assert is_legacy("Other clients") and not is_legacy("Mobile Apps and Desktop clients")
    assert Location("Office", True, ["203.0.113.0/24", "100.64.0.0/10"]).widest == 10


def test_a_good_tenant_has_no_findings(tmp_path):
    d, rv, c = codes(write(tmp_path, [MFA, LEG, ADM], good_week()))
    assert c == set() and rv.score == 100.0 and rv.status == "GREEN" and all(b["status"] == "ok" for b in rv.baseline)


def test_missing_baseline_and_report_only_counts_as_missing(tmp_path):
    ro = LEG[:]
    ro[1] = "enabledForReportingButNotEnforced"
    d, rv, c = codes(write(tmp_path, [MFA, ro], good_week()))
    assert {"BASE-LEGACY", "BASE-ADMIN", "REPORT-ONLY"} <= c
    b = next(x for x in rv.findings if x.code == "BASE-LEGACY")
    assert b.severity == "RED" and "report-only" in b.text


def test_a_country_block_is_not_a_legacy_block(tmp_path):
    geo = ["Geo", "enabled", "All", "bg@x.example", "All", "", "all", "All", "Allowed", "block", "OR", "", "2026-01-01", "2026-06-01"]
    d, rv, c = codes(write(tmp_path, [MFA, ADM, geo], good_week()))
    assert "BASE-LEGACY" in c


def test_report_only_impact_from_the_sign_in_log(tmp_path):
    ro = LEG[:]
    ro[1] = "enabledForReportingButNotEnforced"
    s = good_week() + [si("ann@x.example", client="IMAP4", auth="singleFactorAuthentication", ca="notApplied", pol="Block legacy=reportOnlyFailure")] * 3
    d, rv, c = codes(write(tmp_path, [MFA, ADM, ro], s))
    f = next(x for x in rv.findings if x.code == "REPORT-ONLY")
    assert "3 sign-ins of 1 user" in f.text and "LEGACY" in c and next(p for p in rv.policies if p["policy"] == "Block legacy")["report_only_failure"] == 3


def test_disabled_and_empty_target(tmp_path):
    dis = ["Old", "disabled", "All", "", "All", "", "all", "", "", "mfa", "OR", "", "2025-01-01", "2026-01-10"]
    pilot = ["Pilot", "enabled", "group:Pilot", "", "Sales app", "", "all", "", "", "compliantDevice", "OR", "", "2026-10-01", "2026-10-01"]
    d, rv, c = codes(write(tmp_path, [MFA, LEG, ADM, dis, pilot], good_week(), groups=[["Pilot", ""]]))
    assert {"DISABLED", "EMPTY-TARGET"} <= c


def test_broad_and_stale_exclusions(tmp_path):
    users = USERS + [[f"u{i}@x.example", "Member", "yes" if i else "no", "", "2026-11-20" if i > 1 else "2026-03-01", "no"] for i in range(12)]
    mfa = MFA[:]
    mfa[3] = "bg@x.example;group:Excl"
    d, rv, c = codes(write(tmp_path, [mfa, LEG, ADM], good_week(), users=users, groups=[["Excl", f"u{i}@x.example"] for i in range(12)]))
    broad = next(x for x in rv.findings if x.code == "EXCLUSION-BROAD")
    stale = next(x for x in rv.findings if x.code == "EXCLUSION-STALE")
    assert "12 members" in broad.text and "2 excluded accounts" in stale.text


def test_breakglass_not_excluded_and_used(tmp_path):
    mfa = MFA[:]
    mfa[3] = ""
    s = good_week() + [si("bg@x.example", t="2026-11-14 11:42:00")]
    d, rv, c = codes(write(tmp_path, [mfa, LEG, ADM], s))
    assert {"BREAKGLASS", "BREAKGLASS-USED"} <= c and rv.decisions[0]["decision"].startswith("Exclude the break-glass")


def test_wide_trusted_location(tmp_path):
    mfa = MFA[:]
    mfa[8] = "Office"
    d, rv, c = codes(write(tmp_path, [mfa, LEG, ADM], good_week(), locations=[["Office", "yes", "203.0.113.0/24;100.64.0.0/10", ""]]))
    assert "LOCATION-WIDE" in c and "/10" in next(x for x in rv.findings if x.code == "LOCATION-WIDE").text


def test_sign_ins_with_no_policy_and_why(tmp_path):
    mfa = MFA[:]
    mfa[3] = "bg@x.example;Guests"
    mfa[8] = "Office"
    s = good_week()[:2] + [si("gus@x.example", ca="notApplied", auth="singleFactorAuthentication", pol="MFA all=notApplied"),
                           si("ann@x.example", ca="notApplied", auth="singleFactorAuthentication", ip="203.0.113.9", pol="MFA all=notApplied")]
    d, rv, c = codes(write(tmp_path, [mfa, LEG, ADM], s, locations=[["Office", "yes", "203.0.113.0/24", ""]]))
    f = next(x for x in rv.findings if x.code == "NOT-APPLIED")
    assert f.severity == "AMBER" and "1 guests" in f.text and "1 from a trusted location" in f.text and rv.score == 50.0
    assert "BASE-GUEST" in c and {u["user"] for u in rv.uncovered} == {"gus@x.example", "ann@x.example"}


def test_admin_single_factor(tmp_path):
    s = good_week() + [si("bob@x.example", ca="notApplied", auth="singleFactorAuthentication", app="Azure portal", pol="")]
    d, rv, c = codes(write(tmp_path, [MFA, LEG, ADM], s))
    assert "ADMIN-SINGLE-FACTOR" in c and next(x for x in rv.findings if x.code == "NOT-APPLIED").severity == "RED"


def test_other_column_names_and_missing_files(tmp_path):
    (tmp_path / "policies.csv").write_text("DisplayName,Status,Users,Apps,BuiltInControls\nMFA,enabled,All,All,mfa\n", encoding="utf-8")
    (tmp_path / "signins.csv").write_text("CreatedDateTime,UserPrincipalName,AppDisplayName,ClientAppUsed,ConditionalAccessStatus,AuthenticationRequirement\n"
                                          "2026-11-20T10:00:00Z,a@x.example,Teams,Browser,success,multiFactorAuthentication\n", encoding="utf-8")
    d = load(tmp_path)
    assert d.policies[0].needs_mfa and d.signins[0].multifactor and d.signins[0].ca == "success"
    (tmp_path / "signins.csv").unlink()
    try:
        load(tmp_path)
        assert False
    except FileNotFoundError as exc:
        assert "signins.csv" in str(exc)


def test_demo_end_to_end(tmp_path):
    data = simulate.write(tmp_path / "data")
    sm = run(data, tmp_path / "out")
    for name in OUTPUTS:
        assert (tmp_path / "out" / name).exists(), name
    rv = review(load(data))
    assert {"BASE-LEGACY", "BASE-GUEST", "REPORT-ONLY", "DISABLED", "EMPTY-TARGET", "LOCATION-WIDE", "EXCLUSION-BROAD", "EXCLUSION-STALE",
            "BREAKGLASS", "BREAKGLASS-USED", "NOT-APPLIED", "LEGACY", "ADMIN-SINGLE-FACTOR"} <= {f.code for f in rv.findings}
    assert sm["status"] == "RED" and sm["policies"] == 7 and sm["baseline_missing"] == 2 and sm["decisions"] == 6


def test_demo_sign_ins_agree_with_the_policies(tmp_path):
    d = load(simulate.write(tmp_path / "data"))
    for x in d.signins:
        enforced = [r for r in x.results.values() if r in ("success", "failure")]
        assert x.ca == ("failure" if "failure" in enforced else "success" if enforced else "notApplied")
        assert x.success == (x.ca != "failure")


def test_demo_is_deterministic(tmp_path):
    def digest(folder):
        return {p.name: hashlib.sha1(p.read_bytes()).hexdigest() for p in sorted(folder.iterdir())}
    a = run(simulate.write(tmp_path / "a"), tmp_path / "oa")
    b = run(simulate.write(tmp_path / "b"), tmp_path / "ob")
    assert a == b and digest(tmp_path / "a") == digest(tmp_path / "b") and digest(tmp_path / "oa") == digest(tmp_path / "ob")
