"""The review. First the organisation's baseline: is there an enabled policy that requires MFA for every user and app,
one that blocks legacy authentication, one that asks admins for a stronger method and one that covers guests. Then each
policy on its own: report-only or disabled for too long (with what it would have done in the sign-in log), exclusions
that are too broad or point at accounts that are gone, break-glass accounts that a policy could lock out, trusted
locations that are too wide, and policies that target an empty group. Then the sign-in log itself: successful sign-ins
that no policy touched, legacy authentication that still works, and admins signing in with one factor. Each finding has a
severity, an owner and a due date; a coverage score; decisions."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta

from .model import Data, Policy, in_net, is_legacy

AREAS = {"baseline": "Baseline gaps", "policies": "Policies", "exclusions": "Exclusions and break-glass", "signins": "Sign-in evidence"}
SEV = {"RED": 0, "AMBER": 1}


@dataclass
class Finding:
    code: str
    severity: str
    area: str
    subject: str
    text: str
    owner: str = ""
    due: datetime | None = None
    action: str = ""


@dataclass
class Review:
    findings: list[Finding] = field(default_factory=list)
    baseline: list[dict] = field(default_factory=list)
    policies: list[dict] = field(default_factory=list)
    exclusions: list[dict] = field(default_factory=list)
    apps: list[dict] = field(default_factory=list)
    uncovered: list[dict] = field(default_factory=list)
    decisions: list[dict] = field(default_factory=list)
    start: datetime | None = None
    score: float = 0.0
    mfa_rate: float = 0.0
    status: str = "GREEN"


def pl(n: int, word: str, plural: str | None = None) -> str:
    return f"{n:g} {word if n == 1 else plural or word + 's'}"


def review(d: Data) -> Review:
    s = d.settings
    rv = Review()
    rv.start = s.review - timedelta(days=s.days)
    own = s.owners
    users = {u.upn.lower(): u for u in d.users}
    bg = {u for u, x in users.items() if x.breakglass}
    admins = {u for u, x in users.items() if x.roles}
    groups = {g.lower(): m for g, m in d.groups.items()}
    locs = {l.name.lower(): l for l in d.locations}

    def add(f: Finding):
        f.due = f.due or datetime.combine(s.review.date() + timedelta(days=7 if f.severity == "RED" else 30), time(17, 0))
        rv.findings.append(f)

    def who(targets: list[str]) -> set:
        out = set()
        for t in targets:
            low = t.lower()
            if low == "all":
                out |= set(users)
            elif low in ("guests", "guestsorexternalusers"):
                out |= {u for u, x in users.items() if x.type.lower() == "guest"}
            elif low.startswith("group:"):
                out |= groups.get(low[6:].strip(), set())
            elif low.startswith("role:"):
                r = low[5:].strip()
                out |= {u for u, x in users.items() if r in [y.lower() for y in x.roles]}
            elif "@" in low:
                out.add(low)
        return out

    def scope(p: Policy) -> set:
        return who(p.include_users) - who(p.exclude_users)

    def all_users(p):
        return any(t.lower() == "all" for t in p.include_users)

    def all_apps(p):
        return any(a.lower() == "all" for a in p.include_apps)

    sins = [x for x in d.signins if rv.start <= x.time <= s.review]
    ok = [x for x in sins if x.success]
    by_policy = defaultdict(Counter)
    users_policy = defaultdict(lambda: defaultdict(set))
    for x in sins:
        for n, r in x.results.items():
            by_policy[n.lower()][r] += 1
            users_policy[n.lower()][r].add(x.user.lower())

    # --- baseline: what the organisation expects to be enforced
    enabled = [p for p in d.policies if p.state == "enabled"]
    reponly = [p for p in d.policies if p.state == "report-only"]
    checks = [
        ("BASE-MFA", "MFA for every user and app", "RED", lambda p: all_users(p) and all_apps(p) and p.needs_mfa and not p.blocks,
         "Create or enable a policy that requires MFA for all users and all cloud apps, with the break-glass accounts excluded"),
        ("BASE-LEGACY", "Legacy authentication blocked", "RED", lambda p: all_users(p) and p.blocks and not p.include_locations and not p.exclude_locations
         and {"exchangeactivesync", "other"} <= {c.lower() for c in p.client_apps},
         "Enable a policy that blocks Exchange ActiveSync and other clients for all users, after moving what still uses them"),
        ("BASE-ADMIN", "Stronger method for admins", "AMBER", lambda p: any(t.lower().startswith("role:") for t in p.include_users) and bool(p.strength),
         "Require an authentication strength (for example phishing-resistant MFA) for the admin roles"),
        ("BASE-GUEST", "MFA for guests", "AMBER", lambda p: (any(t.lower() in ("guests", "guestsorexternalusers") for t in p.include_users)
         or (all_users(p) and not any(t.lower() in ("guests", "guestsorexternalusers") for t in p.exclude_users))) and p.needs_mfa,
         "Require MFA for guests and external users, in their own policy or by not excluding them from the MFA policy"),
    ]
    for code, label, sev, test, action in checks:
        on = [p.name for p in enabled if test(p)]
        ro = [p.name for p in reponly if test(p)]
        rv.baseline.append({"control": label, "code": code, "enforced_by": ", ".join(on), "report_only": ", ".join(ro), "status": "ok" if on else "missing"})
        if not on:
            add(Finding(code, sev, "baseline", label, f"{label}: no enabled policy provides it" + (f" ({', '.join(ro)} is in report-only)" if ro else ""),
                        own["identity"], action=action))

    # --- each policy
    exclusions_seen = []
    for p in d.policies:
        age = (s.review - p.modified).days if p.modified else None
        r = by_policy[p.name.lower()]
        if p.state == "report-only" and (age is None or age > s.report_only_days):
            fail = r["reportOnlyFailure"] + r["reportOnlyInterrupted"]
            hit = users_policy[p.name.lower()]["reportOnlyFailure"] | users_policy[p.name.lower()]["reportOnlyInterrupted"]
            add(Finding("REPORT-ONLY", "AMBER", "policies", p.name, f"{p.name}: in report-only " + (f"for {age} days" if age is not None else "with no change date")
                        + (f"; it would have blocked or challenged {pl(fail, 'sign-in')} of {pl(len(hit), 'user')} in the period" if fail else
                           "; it would not have stopped any sign-in in the period"), own["identity"],
                        action="Fix what it would block, then switch it on, or delete it" if fail else "Switch it on, or delete it"))
        if p.state == "disabled" and (age is None or age > s.disabled_days):
            add(Finding("DISABLED", "AMBER", "policies", p.name, f"{p.name}: disabled " + (f"for {age} days" if age is not None else "with no change date"),
                        own["identity"], action="Delete it, or write down why it is kept"))
        for t in p.include_users:
            if t.lower().startswith("group:") and not groups.get(t[6:].strip().lower()):
                add(Finding("EMPTY-TARGET", "AMBER", "policies", p.name, f"{p.name}: targets {t[6:].strip()}, which has no members, so it applies to nobody",
                            own["identity"], action="Fill the group or retire the policy"))
        # trusted locations used to skip a control
        for ln in p.exclude_locations:
            loc = locs.get(ln.lower())
            if loc and loc.trusted and p.state != "disabled" and (p.needs_mfa or p.blocks):
                wide = loc.widest
                if (wide is not None and wide < s.wide_prefix) or loc.countries:
                    add(Finding("LOCATION-WIDE", "AMBER", "policies", p.name, f"{p.name}: skipped from trusted location {loc.name}, which covers "
                                + (f"a /{wide} range" if wide is not None and wide < s.wide_prefix else f"whole countries ({', '.join(loc.countries)})"),
                                own["security"], action="Narrow the location to the office egress addresses, or stop excluding it"))
        # exclusions
        if p.state != "disabled":
            for t in p.exclude_users:
                low = t.lower()
                members = who([t]) if (low.startswith("group:") or "@" in low or low.startswith("role:")) else set()
                if low in ("guests", "guestsorexternalusers"):
                    continue
                stale = {u for u in members if u in users and not users[u].breakglass and
                         (not users[u].enabled or users[u].last is None or (s.review - users[u].last).days > s.stale_days)}
                exclusions_seen.append({"policy": p.name, "excluded": t, "members": len(members), "stale": len(stale),
                                        "breakglass": len(members & bg)})
                if low.startswith("group:") and len(members - bg) > s.exclusion_max:
                    add(Finding("EXCLUSION-BROAD", "AMBER", "exclusions", p.name, f"{p.name}: excludes {t[6:]} with {pl(len(members - bg), 'member')}",
                                own["identity"], action=f"Cut the group to the accounts that really need it (at most {s.exclusion_max}), each with an owner and a date"))
                if stale:
                    add(Finding("EXCLUSION-STALE", "AMBER", "exclusions", p.name, f"{p.name}: {pl(len(stale), 'excluded account')} disabled or without a sign-in for "
                                f"{s.stale_days} days ({', '.join(sorted(stale)[:4])}{'…' if len(stale) > 4 else ''})", own["identity"],
                                action="Remove them from the exclusion"))
        # break-glass: an enabled policy that blocks or asks for something must exclude every break-glass account
        if p.state == "enabled" and bg and (p.blocks or p.needs_mfa or p.grant):
            locked = sorted((bg & who(p.include_users)) - who(p.exclude_users))
            if locked:
                add(Finding("BREAKGLASS", "RED", "exclusions", p.name, f"{p.name}: applies to break-glass {pl(len(locked), 'account')} {', '.join(locked)}",
                            own["identity"], action="Exclude every break-glass account from the policy, and keep watching their sign-ins"))
        rv.policies.append({"policy": p.name, "state": p.state, "users": ", ".join(p.include_users), "excluded": ", ".join(p.exclude_users),
                            "apps": ", ".join(p.include_apps), "clients": ", ".join(p.client_apps), "controls": ", ".join(p.grant + ([p.strength] if p.strength else [])),
                            "in_scope": len(scope(p)), "modified": p.modified.date().isoformat() if p.modified else "",
                            "success": r["success"], "failure": r["failure"], "report_only_failure": r["reportOnlyFailure"] + r["reportOnlyInterrupted"],
                            "findings": ""})
    rv.exclusions = exclusions_seen

    # --- the sign-in log
    bgs = [x for x in ok if x.user.lower() in bg]
    if bgs:
        names = sorted({x.user for x in bgs})
        add(Finding("BREAKGLASS-USED", "AMBER", "exclusions", ", ".join(names), f"{pl(len(bgs), 'sign-in')} with break-glass accounts in the period "
                    f"(last {max(x.time for x in bgs):%d %b %H:%M})", own["security"], action="Check who used it and why; it should only be used in an emergency"))
    inter = [x for x in ok if x.interactive and x.user.lower() not in bg]
    none = [x for x in inter if x.ca == "notApplied"]
    if none:
        us = {x.user.lower() for x in none}
        adm = us & admins
        apps = Counter(x.app for x in none).most_common(3)
        trusted = [n for l in d.locations if l.trusted for n in l.networks]
        excluded = set()
        for p in enabled:
            if p.needs_mfa:
                excluded |= who([t for t in p.exclude_users if t.lower() not in ("guests", "guestsorexternalusers")])
        why = Counter()
        for x in none:
            u = x.user.lower()
            if users.get(u) and users[u].type.lower() == "guest":
                why["guests"] += 1
            elif u in excluded:
                why["excluded accounts"] += 1
            elif any(x.ip and in_net(x.ip, n) for n in trusted):
                why["from a trusted location"] += 1
            else:
                why["other"] += 1
        add(Finding("NOT-APPLIED", "RED" if adm else "AMBER", "signins", "Sign-ins with no policy", f"{pl(len(none), 'successful sign-in')} of "
                    f"{pl(len(us), 'user')} that no enforced policy touched" + (f", {pl(len(adm), 'admin')} among them" if adm else "")
                    + f": {', '.join(f'{n} {k}' for k, n in why.most_common())} (mostly {', '.join(a for a, _ in apps)})", own["identity"],
                    action="Close the exclusion or location that lets each group through"))
        for u in sorted(us):
            xs = [x for x in none if x.user.lower() == u]
            rv.uncovered.append({"user": xs[0].user, "type": users[u].type if u in users else "", "admin": "yes" if u in admins else "",
                                 "sign_ins": len(xs), "apps": ", ".join(sorted({x.app for x in xs})), "countries": ", ".join(sorted({x.country for x in xs if x.country}))})
    leg = [x for x in ok if is_legacy(x.client)]
    if leg:
        us = sorted({x.user for x in leg})
        cl = Counter(x.client for x in leg).most_common(3)
        add(Finding("LEGACY", "RED", "signins", "Legacy authentication", f"{pl(len(leg), 'successful sign-in')} with legacy clients by {pl(len(us), 'account')} "
                    f"({', '.join(f'{c} {n}' for c, n in cl)}): {', '.join(us[:5])}{'…' if len(us) > 5 else ''}", own["messaging"],
                    action="Move each one to modern authentication or OAuth, then block legacy clients"))
    sf = [x for x in inter if x.user.lower() in admins and not x.multifactor]
    if sf:
        us = sorted({x.user for x in sf})
        add(Finding("ADMIN-SINGLE-FACTOR", "RED", "signins", "Admin sign-ins", f"{pl(len(sf), 'admin sign-in')} with a single factor by {', '.join(us)}",
                    own["security"], action="Make sure every admin role is in the admin policy and not in any exclusion"))

    # --- per app
    per = defaultdict(list)
    for x in inter:
        per[x.app].append(x)
    for app, xs in sorted(per.items(), key=lambda kv: -len(kv[1])):
        rv.apps.append({"app": app, "sign_ins": len(xs), "users": len({x.user.lower() for x in xs}),
                        "covered": round(100 * sum(x.ca == "success" for x in xs) / len(xs), 1),
                        "mfa": round(100 * sum(x.multifactor for x in xs) / len(xs), 1)})

    for r in rv.policies:
        r["findings"] = " ".join(sorted({f.code for f in rv.findings if f.subject == r["policy"]}))
    rv.score = round(100 * sum(x.ca == "success" for x in inter) / len(inter), 1) if inter else 100.0
    rv.mfa_rate = round(100 * sum(x.multifactor for x in inter) / len(inter), 1) if inter else 100.0

    # --- decisions
    def dec(t, detail, owner, due):
        rv.decisions.append({"decision": t, "detail": detail, "owner": owner, "due": due})
    soon = datetime.combine(s.review.date() + timedelta(days=7), time(17, 0))
    bgf = [f for f in rv.findings if f.code == "BREAKGLASS"]
    if bgf:
        dec(f"Exclude the break-glass accounts from {pl(len(bgf), 'policy', 'policies')} today", ", ".join(f.subject for f in bgf), own["identity"],
            datetime.combine(s.review.date(), time(17, 0)))
    if any(f.code in ("LEGACY", "BASE-LEGACY") for f in rv.findings):
        ro = [p.name for p in reponly if checks[1][3](p)]
        dec("Block legacy authentication: move the accounts that still use it, then switch the block on",
            (f"{ro[0]} is ready in report-only; " if ro else "") + ", ".join(sorted({x.user for x in leg})[:6]), own["messaging"], soon + timedelta(days=14))
    ex = [f for f in rv.findings if f.code in ("EXCLUSION-BROAD", "EXCLUSION-STALE", "NOT-APPLIED", "LOCATION-WIDE")]
    if ex:
        dec(f"Clean up the exclusions and trusted locations behind {pl(len(ex), 'finding')}", ", ".join(sorted({f.subject for f in ex})), own["identity"], soon + timedelta(days=7))
    ro = [f for f in rv.findings if f.code in ("REPORT-ONLY", "DISABLED", "EMPTY-TARGET")]
    if ro:
        dec(f"Decide on {pl(len(ro), 'policy', 'policies')} that do nothing today: switch on or delete", ", ".join(f.subject for f in ro), own["identity"], soon + timedelta(days=21))
    adm = [f for f in rv.findings if f.code in ("ADMIN-SINGLE-FACTOR", "BASE-ADMIN")]
    if adm:
        dec("Bring every admin under the stronger-method policy", "; ".join(f.text for f in adm)[:240], own["security"], soon)
    gst = [f for f in rv.findings if f.code == "BASE-GUEST"]
    if gst:
        dec("Require MFA for guests", gst[0].text, own["identity"], soon + timedelta(days=21))

    red = any(f.severity == "RED" for f in rv.findings)
    amber = any(f.severity == "AMBER" for f in rv.findings)
    rv.status = "RED" if red or rv.score < s.score_red else "AMBER" if amber or rv.score < s.score_amber else "GREEN"
    rv.findings.sort(key=lambda f: (SEV[f.severity], list(AREAS).index(f.area), f.code, f.subject))
    return rv


def summary(d: Data, rv: Review) -> dict:
    c = Counter(f.code for f in rv.findings)
    return {"status": rv.status, "score": rv.score, "mfa": rv.mfa_rate, "previous": d.settings.previous_score, "policies": len(d.policies),
            "enabled": sum(p.state == "enabled" for p in d.policies), "report_only": sum(p.state == "report-only" for p in d.policies),
            "signins": sum(1 for x in d.signins if rv.start <= x.time <= d.settings.review), "uncovered_users": len(rv.uncovered),
            "baseline_missing": sum(1 for b in rv.baseline if b["status"] != "ok"), "legacy": c["LEGACY"],
            "red": sum(1 for f in rv.findings if f.severity == "RED"), "amber": sum(1 for f in rv.findings if f.severity == "AMBER"),
            "decisions": len(rv.decisions)}
