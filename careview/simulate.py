"""The fictional demo: Adatum Insurance, reviewing its Conditional Access on Tuesday 24 November 2026 with the sign-in log
of the last 30 days. Seven policies, 48 accounts (members, admins, guests, service accounts and two break-glass
accounts) and two named locations. The sign-ins are worked out from the policies with a small evaluator, so the result of
every sign-in and every policy agrees with what the policies say. Every name, address and figure is made up; the problems
are placed on purpose. The output is deterministic: the same files every run."""
from __future__ import annotations

import csv
import ipaddress
import json
import random
from datetime import date, datetime, timedelta
from pathlib import Path

REVIEW = "2026-11-24 09:00:00"
DOMAIN = "adatum-insurance.example"
O365 = {"Office 365 Exchange Online", "Microsoft Teams", "Office 365 SharePoint Online"}

FIRST = ["lucia", "mateo", "sofia", "hugo", "martina", "leo", "paula", "daniel", "julia", "alvaro", "carmen", "pablo", "irene", "diego", "noa",
         "adrian", "elena", "marcos", "sara", "javier", "laura", "ruben", "alba", "ivan", "clara", "sergio", "nerea", "raul", "eva", "oscar"]
LAST = ["garcia", "lopez", "martin", "sanchez", "romero", "navarro", "torres", "dominguez", "vazquez", "ramos", "gil", "serrano", "molina",
        "morales", "ortega", "delgado", "castro", "ortiz", "rubio", "marin", "sanz", "nunez", "iglesias", "medina", "garrido", "cortes",
        "castillo", "santos", "lozano", "guerrero"]

SETTINGS = {
    "organisation": "Adatum Insurance",
    "review": REVIEW,
    "days": 30,
    "report_only_days": 30,
    "disabled_days": 90,
    "exclusion_max": 10,
    "stale_days": 90,
    "wide_prefix": 16,
    "previous_score": 89.6,
    "owners": {"identity": "Irene Molina (Identity)", "security": "Raúl Ortega (Security)", "messaging": "Clara Sanz (Messaging)"},
}

POLICIES = [  # Policy, State, IncludeUsers, ExcludeUsers, IncludeApps, ExcludeApps, ClientApps, IncludeLocations, ExcludeLocations, Grant, Operator, AuthStrength, Created, Modified
    ("CA001 Require MFA for all users", "enabled", "All", f"group:CA-Exclude-MFA;Guests;bg-01@{DOMAIN}", "All", "", "all", "", "Madrid office", "mfa", "OR", "",
     "2025-02-11", "2026-06-02"),
    ("CA002 Block legacy authentication", "enabledForReportingButNotEnforced", "All", f"bg-01@{DOMAIN};bg-02@{DOMAIN}", "All", "", "exchangeActiveSync;other", "", "",
     "block", "OR", "", "2026-08-20", "2026-08-20"),
    ("CA003 Admins: phishing-resistant MFA", "enabled", "role:Global Administrator;role:Exchange Administrator;role:Security Administrator",
     f"bg-01@{DOMAIN};bg-02@{DOMAIN}", "All", "", "all", "", "", "", "OR", "Phishing-resistant MFA", "2025-02-11", "2026-09-14"),
    ("CA004 Compliant device for Office 365", "enabled", "All", f"Guests;bg-01@{DOMAIN};bg-02@{DOMAIN}", "Office365", "", "browser;mobileAppsAndDesktopClients",
     "", "", "compliantDevice;domainJoinedDevice", "OR", "", "2025-03-03", "2026-05-19"),
    ("CA005 Guests: require MFA", "disabled", "Guests", "", "All", "", "all", "", "", "mfa", "OR", "", "2025-06-30", "2026-03-10"),
    ("CA006 Block sign-ins outside allowed countries", "enabled", "All", f"Guests;bg-01@{DOMAIN};bg-02@{DOMAIN}", "All", "", "all", "All", "Allowed countries",
     "block", "OR", "", "2025-02-11", "2026-04-02"),
    ("CA007 Sales app: compliant device (pilot)", "enabled", "group:Pilot-Sales-App", "", "Sales app", "", "all", "", "", "compliantDevice", "OR", "",
     "2026-10-01", "2026-10-01"),
]

LOCATIONS = [("Madrid office", "yes", "203.0.113.0/24;100.64.0.0/10", ""), ("Allowed countries", "no", "", "ES;PT;FR;GB;IE;DE;NL;IT")]


def _users():
    rnd = random.Random(62)
    rows = []                                      # UPN, Type, Enabled, Roles, LastSignIn, BreakGlass
    for i in range(30):
        rows.append([f"{FIRST[i]}.{LAST[i]}@{DOMAIN}", "Member", "yes", "", "", "no"])
    rows[0][3] = "Global Administrator"            # lucia.garcia
    rows[1][3] = "Exchange Administrator"          # mateo.lopez
    rows += [[f"marta.solis@{DOMAIN}", "Member", "yes", "Helpdesk Administrator", "", "no"],
             [f"svc-scanner@{DOMAIN}", "Member", "yes", "", "", "no"],
             [f"svc-crm-sync@{DOMAIN}", "Member", "yes", "", "", "no"],
             [f"bg-01@{DOMAIN}", "Member", "yes", "Global Administrator", "", "yes"],
             [f"bg-02@{DOMAIN}", "Member", "yes", "Global Administrator", "", "yes"]]
    for n in ("andres.prieto", "rocio.blanco", "tomas.herrero"):            # leavers still in the exclusion group, disabled
        rows.append([f"{n}@{DOMAIN}", "Member", "no", "", "2026-07-15", "no"])
    for n in ("board.travel1", "board.travel2"):                            # excluded for a trip in spring, no sign-in since
        rows.append([f"{n}@{DOMAIN}", "Member", "yes", "", "2026-05-08", "no"])
    for n in ("kiosk-recepcion", "kiosk-sala1", "kiosk-sala2", "meeting-display"):
        rows.append([f"{n}@{DOMAIN}", "Member", "yes", "", "", "no"])
    for n in ("ana.perez_partner.example#EXT#", "luis.mora_broker.example#EXT#", "eva.ruiz_audit.example#EXT#", "tom.reed_vendor.example#EXT#"):
        rows.append([f"{n}@{DOMAIN}", "Guest", "yes", "", "", "no"])
    return rows


EXCLUDE_MFA = ["svc-scanner", "svc-crm-sync", "marta.solis", "andres.prieto", "rocio.blanco", "tomas.herrero", "board.travel1", "board.travel2",
               "kiosk-recepcion", "kiosk-sala1", "kiosk-sala2", "meeting-display", "paula.torres", "daniel.dominguez"]


def _groups():
    rows = [["CA-Exclude-MFA", f"{n}@{DOMAIN}"] for n in EXCLUDE_MFA]
    rows.append(["Pilot-Sales-App", ""])
    return rows


class _Eval:
    """Just enough of Conditional Access to make the demo sign-ins agree with the policies."""

    def __init__(self, users):
        self.u = {r[0]: r for r in users}
        self.groups = {}
        for g, m in _groups():
            self.groups.setdefault(g, set())
            if m:
                self.groups[g].add(m)

    def _who(self, spec):
        out = set()
        for t in [x for x in spec.split(";") if x]:
            if t == "All":
                out |= set(self.u)
            elif t == "Guests":
                out |= {k for k, r in self.u.items() if r[1] == "Guest"}
            elif t.startswith("group:"):
                out |= self.groups.get(t[6:], set())
            elif t.startswith("role:"):
                out |= {k for k, r in self.u.items() if t[5:] in r[3].split(";")}
            else:
                out.add(t)
        return out

    def run(self, user, app, client, loc, country, compliant):
        res, enforced_ok, enforced_fail, mfa = {}, False, False, False
        legacy = client not in ("Browser", "Mobile Apps and Desktop clients")
        for p in POLICIES:
            name, st, inc, exc, apps, _, clients, incl, excl, grant, op, strength = p[:12]
            if st == "disabled":
                continue
            ok_user = user in self._who(inc) - self._who(exc)
            ok_app = apps == "All" or (apps == "Office365" and app in O365) or app in apps.split(";")
            cl = clients.split(";")
            ok_client = "all" in cl or ("browser" in cl and client == "Browser") or ("mobileAppsAndDesktopClients" in cl and client == "Mobile Apps and Desktop clients") \
                or ("exchangeActiveSync" in cl and client == "Exchange ActiveSync") or ("other" in cl and legacy and client != "Exchange ActiveSync")
            in_loc = lambda n: (n == "Madrid office" and loc == "office") or (n == "Allowed countries" and country in LOCATIONS[1][3].split(";")) or n == "All"
            ok_loc = (not incl or any(in_loc(n) for n in incl.split(";"))) and not any(in_loc(n) for n in excl.split(";") if n)
            ro = st != "enabled"
            if not (ok_user and ok_app and ok_client and ok_loc):
                res[name] = "reportOnlyNotApplied" if ro else "notApplied"
                continue
            g = grant.split(";") if grant else []
            if "block" in g:
                good = False
            else:
                needs = [("mfa" in g or bool(strength)) and not legacy, "compliantDevice" in g and compliant, "domainJoinedDevice" in g and compliant]
                asked = [("mfa" in g or bool(strength)), "compliantDevice" in g, "domainJoinedDevice" in g]
                good = any(n for n, a in zip(needs, asked) if a) if op == "OR" else all(n for n, a in zip(needs, asked) if a)
            res[name] = ("reportOnlySuccess" if good else "reportOnlyFailure") if ro else ("success" if good else "failure")
            if not ro:
                enforced_ok |= good
                enforced_fail |= not good
                mfa |= good and ("mfa" in g or bool(strength))
        ca = "failure" if enforced_fail else "success" if enforced_ok else "notApplied"
        return ca, mfa, res


def signins(users) -> list[list]:
    rnd = random.Random(624)
    ev = _Eval(users)
    end = datetime(2026, 11, 24, 9)
    days = [end.date() - timedelta(days=i) for i in range(30, 0, -1)]
    apps_member = ["Office 365 Exchange Online"] * 4 + ["Microsoft Teams"] * 4 + ["Office 365 SharePoint Online"] * 2 + ["HR portal", "Expense app"]
    rows = []

    def add(t, user, app, client, loc, country, compliant=True):
        ip = f"203.0.113.{rnd.randint(10, 200)}" if loc == "office" else f"198.51.100.{rnd.randint(10, 200)}"
        ca, mfa, res = ev.run(user, app, client, loc, country, compliant)
        rows.append([t.strftime("%Y-%m-%d %H:%M:%S"), user, app, client, "yes" if client in ("Browser", "Mobile Apps and Desktop clients") else "no",
                     country, ip, "failure" if ca == "failure" else "success", ca, "multiFactorAuthentication" if mfa else "singleFactorAuthentication",
                     ";".join(f"{k}={v}" for k, v in res.items())])

    members = [r[0] for r in users if r[1] == "Member" and r[2] == "yes" and r[5] == "no" and not r[0].startswith(("svc-", "kiosk", "meeting", "board"))]
    for d in days:
        if d.weekday() >= 5:
            continue
        for u in members:
            for _ in range(rnd.choice([1, 1, 2])):
                t = datetime(d.year, d.month, d.day, rnd.randint(8, 18), rnd.randint(0, 59), rnd.randint(0, 59))
                loc = "office" if rnd.random() < 0.6 else "home"
                app = rnd.choice(apps_member + (["Azure portal"] if "@" in u and u.split("@")[0] in ("lucia.garcia", "mateo.lopez", "marta.solis") else []))
                client = "Browser" if app in ("HR portal", "Expense app", "Azure portal") or rnd.random() < 0.4 else "Mobile Apps and Desktop clients"
                add(t, u, app, client, loc, "ES", compliant=rnd.random() > 0.03)
        # the scanner sends mail over SMTP AUTH every working day; the CRM sync reads a mailbox over IMAP
        add(datetime(d.year, d.month, d.day, 7, 5), f"svc-scanner@{DOMAIN}", "Office 365 Exchange Online", "Authenticated SMTP", "office", "ES")
        add(datetime(d.year, d.month, d.day, 6, 30), f"svc-crm-sync@{DOMAIN}", "Office 365 Exchange Online", "IMAP4", "home", "ES")
        for k in ("kiosk-recepcion", "kiosk-sala1"):
            add(datetime(d.year, d.month, d.day, 8, 2), f"{k}@{DOMAIN}", "Microsoft Teams", "Mobile Apps and Desktop clients", "office", "ES")
        if d.weekday() in (1, 3):
            for g in [r[0] for r in users if r[1] == "Guest"]:
                add(datetime(d.year, d.month, d.day, rnd.randint(9, 17), rnd.randint(0, 59)), g, "Office 365 SharePoint Online", "Browser", "home",
                    rnd.choice(["ES", "PT", "GB", "US"]))
    # two old phones still on Exchange ActiveSync, syncing over the office Wi-Fi
    for d in days[::3]:
        for u in (f"pablo.serrano@{DOMAIN}", f"alba.iglesias@{DOMAIN}"):
            add(datetime(d.year, d.month, d.day, 9, 15), u, "Office 365 Exchange Online", "Exchange ActiveSync", "office", "ES")
    # a break-glass account used on a Saturday, and a sign-in attempt from outside the allowed countries
    add(datetime(2026, 11, 14, 11, 42), f"bg-02@{DOMAIN}", "Azure portal", "Browser", "home", "ES")
    add(datetime(2026, 11, 19, 3, 12), f"ivan.medina@{DOMAIN}", "Office 365 Exchange Online", "Browser", "home", "BR")
    return sorted(rows, key=lambda r: (r[0], r[1]))


def _csv(path: Path, header: list[str], rows: list) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def write(folder: Path) -> Path:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    users = _users()
    sis = signins(users)
    last = {}
    for r in sis:
        if r[7] == "success":
            last[r[1]] = r[0]
    for r in users:
        if r[0] in last:
            r[4] = last[r[0]]
    _csv(folder / "policies.csv", ["Policy", "State", "IncludeUsers", "ExcludeUsers", "IncludeApps", "ExcludeApps", "ClientApps", "IncludeLocations",
                                   "ExcludeLocations", "Grant", "Operator", "AuthStrength", "Created", "Modified"], POLICIES)
    _csv(folder / "signins.csv", ["Time", "User", "App", "ClientApp", "Interactive", "Country", "IP", "Status", "CAStatus", "Auth", "Policies"], sis)
    _csv(folder / "users.csv", ["User", "Type", "Enabled", "Roles", "LastSignIn", "BreakGlass"], users)
    _csv(folder / "groups.csv", ["Group", "Member"], _groups())
    _csv(folder / "locations.csv", ["Location", "Trusted", "Ranges", "Countries"], LOCATIONS)
    (folder / "settings.json").write_text(json.dumps(SETTINGS, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return folder
