"""Loading: the Conditional Access policies (policies.csv, one row per policy with its conditions and controls), the sign-in
log of the period (signins.csv, with the Conditional Access result of each sign-in and of each policy), the users
(users.csv), group members (groups.csv) and named locations (locations.csv), plus the review settings (settings.json).
Forgiving column names, into plain dataclasses. policies.csv and signins.csv are required."""
from __future__ import annotations

import csv
import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

POLICY_ALIASES = {
    "name": ["Policy", "DisplayName", "Name"],
    "state": ["State", "Status"],
    "include_users": ["IncludeUsers", "Include users", "Users"],
    "exclude_users": ["ExcludeUsers", "Exclude users"],
    "include_apps": ["IncludeApps", "Include apps", "Applications", "Apps"],
    "exclude_apps": ["ExcludeApps", "Exclude apps"],
    "client_apps": ["ClientApps", "Client apps", "ClientAppTypes"],
    "include_locations": ["IncludeLocations", "Include locations", "Locations"],
    "exclude_locations": ["ExcludeLocations", "Exclude locations"],
    "grant": ["Grant", "GrantControls", "BuiltInControls"],
    "operator": ["Operator", "GrantOperator"],
    "strength": ["AuthStrength", "AuthenticationStrength", "Authentication strength"],
    "session": ["Session", "SessionControls"],
    "created": ["Created", "CreatedDateTime"],
    "modified": ["Modified", "ModifiedDateTime"],
}
SIGNIN_ALIASES = {
    "time": ["Time", "CreatedDateTime", "Date"],
    "user": ["User", "UserPrincipalName", "UPN"],
    "app": ["App", "AppDisplayName", "Application"],
    "client": ["ClientApp", "ClientAppUsed", "Client app"],
    "interactive": ["Interactive", "IsInteractive"],
    "country": ["Country", "CountryOrRegion"],
    "ip": ["IP", "IPAddress", "IpAddress"],
    "status": ["Status", "Result"],
    "ca": ["CAStatus", "ConditionalAccessStatus", "CA status"],
    "auth": ["Auth", "AuthenticationRequirement", "Authentication requirement"],
    "policies": ["Policies", "AppliedConditionalAccessPolicies", "Applied policies"],
}
USER_ALIASES = {
    "upn": ["User", "UserPrincipalName", "UPN"],
    "type": ["Type", "UserType"],
    "enabled": ["Enabled", "AccountEnabled"],
    "roles": ["Roles", "AdminRoles", "DirectoryRoles"],
    "last": ["LastSignIn", "Last sign-in", "LastSignInDateTime"],
    "breakglass": ["BreakGlass", "Emergency", "EmergencyAccess"],
}
GROUP_ALIASES = {"group": ["Group", "GroupName", "DisplayName"], "member": ["Member", "User", "UserPrincipalName"]}
LOCATION_ALIASES = {"name": ["Location", "Name", "DisplayName"], "trusted": ["Trusted", "IsTrusted"],
                    "ranges": ["Ranges", "IpRanges", "CIDR"], "countries": ["Countries", "CountriesAndRegions"]}
FILES = {"policies.csv": "Policies", "signins.csv": "Sign-ins", "users.csv": "Users", "groups.csv": "Group members", "locations.csv": "Named locations"}
LEGACY_CLIENTS = ("exchange activesync", "imap", "pop", "smtp", "mapi", "other clients", "autodiscover", "exchange web services",
                  "offline address book", "exchange online powershell", "outlook anywhere")


def _norm(s) -> str:
    s = unicodedata.normalize("NFKD", str(s or "")).encode("ascii", "ignore").decode().lower()
    return re.sub(r"\s+", " ", s).strip()


def key(s) -> str:
    return re.sub(r"[^a-z0-9@._-]+", "", _norm(s))


def yes(v) -> bool:
    return _norm(v) in {"yes", "y", "true", "1", "x"}


def parse_dt(v) -> datetime | None:
    s = str(v or "").strip().replace("Z", "")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M:%S",
                "%d/%m/%Y %H:%M", "%Y-%m-%d", "%d/%m/%Y"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None


def items(v) -> list[str]:
    return [x.strip() for x in re.split(r"[;|]", str(v or "")) if x.strip()]


def state(v) -> str:
    t = _norm(v)
    if "report" in t:
        return "report-only"
    return "enabled" if t in ("enabled", "on", "enforced") else "disabled"


def in_net(ip: str, net) -> bool:
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def is_legacy(client: str) -> bool:
    c = _norm(client)
    return any(c.startswith(x) or x in c for x in LEGACY_CLIENTS)


@dataclass
class Policy:
    name: str
    state: str = "disabled"
    include_users: list = field(default_factory=list)     # All, Guests, group:<name>, role:<name> or a UPN
    exclude_users: list = field(default_factory=list)
    include_apps: list = field(default_factory=list)      # All, Office365 or an app name
    exclude_apps: list = field(default_factory=list)
    client_apps: list = field(default_factory=list)       # all, browser, mobileAppsAndDesktopClients, exchangeActiveSync, other
    include_locations: list = field(default_factory=list)
    exclude_locations: list = field(default_factory=list)
    grant: list = field(default_factory=list)             # block, mfa, compliantDevice, domainJoinedDevice, ...
    operator: str = "OR"
    strength: str = ""
    session: str = ""
    created: datetime | None = None
    modified: datetime | None = None

    @property
    def blocks(self) -> bool:
        return "block" in [g.lower() for g in self.grant]

    @property
    def needs_mfa(self) -> bool:
        return "mfa" in [g.lower() for g in self.grant] or bool(self.strength)


@dataclass
class SignIn:
    time: datetime
    user: str
    app: str = ""
    client: str = ""
    interactive: bool = True
    country: str = ""
    ip: str = ""
    success: bool = True
    ca: str = "notApplied"                                 # success, failure or notApplied
    multifactor: bool = False
    results: dict = field(default_factory=dict)            # policy name -> success, failure, notApplied, reportOnlySuccess, ...


@dataclass
class User:
    upn: str
    type: str = "Member"
    enabled: bool = True
    roles: list = field(default_factory=list)
    last: datetime | None = None
    breakglass: bool = False


@dataclass
class Location:
    name: str
    trusted: bool = False
    ranges: list = field(default_factory=list)
    countries: list = field(default_factory=list)

    @property
    def networks(self) -> list:
        out = []
        for r in self.ranges:
            try:
                out.append(ipaddress.ip_network(r, strict=False))
            except ValueError:
                pass
        return out

    @property
    def widest(self) -> int | None:
        """The shortest IPv4 prefix in the location (the widest range), or None."""
        out = []
        for r in self.ranges:
            try:
                n = ipaddress.ip_network(r, strict=False)
                if n.version == 4:
                    out.append(n.prefixlen)
            except ValueError:
                pass
        return min(out) if out else None


@dataclass
class Settings:
    organisation: str = "Your organisation"
    review: datetime = field(default_factory=datetime.now)
    days: int = 30                         # sign-in period looked at, back from the review
    report_only_days: int = 30             # report-only longer than this needs a decision
    disabled_days: int = 90
    exclusion_max: int = 10                # members excluded from a policy through one group
    stale_days: int = 90                   # an excluded account with no sign-in for this long
    wide_prefix: int = 16                  # a trusted IPv4 range wider than this prefix
    score_amber: float = 98.0
    score_red: float = 95.0
    previous_score: float | None = None
    owners: dict = field(default_factory=lambda: {"identity": "Identity team", "security": "Security", "messaging": "Messaging team"})


@dataclass
class Data:
    policies: list[Policy]
    signins: list[SignIn]
    users: list[User] = field(default_factory=list)
    groups: dict = field(default_factory=dict)             # group name -> set of UPNs
    locations: list[Location] = field(default_factory=list)
    settings: Settings = field(default_factory=Settings)
    sources: dict = field(default_factory=dict)


def _read(path: Path) -> list[dict]:
    raw = path.read_bytes()
    text = raw.decode("utf-16") if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else raw.decode("utf-8-sig")
    head = text.splitlines()[0] if text else ""
    delim = ";" if head.count(";") > head.count(",") and head.count('"') == 0 else ","
    return list(csv.DictReader(text.splitlines(), delimiter=delim))


def _rows(path: Path, aliases: dict) -> list[dict]:
    rows = _read(path)
    fields = list(rows[0].keys()) if rows else []
    lower = {_norm(f): f for f in fields if f}
    pick = {}
    for k, names in aliases.items():
        for n in names:
            if _norm(n) in lower:
                pick[k] = lower[_norm(n)]
                break
    return [{k: str(r.get(col) or "").strip() for k, col in pick.items()} for r in rows]


def _settings(path: Path) -> Settings:
    s = Settings()
    if not path.exists():
        return s
    for k, v in json.loads(path.read_text(encoding="utf-8")).items():
        if k == "review":
            s.review = parse_dt(v) or s.review
        elif k == "owners" and isinstance(v, dict):
            s.owners.update(v)
        elif hasattr(s, k):
            setattr(s, k, v)
    return s


def _results(v: str) -> dict:
    out = {}
    for part in items(v):
        if "=" in part:
            n, r = part.rsplit("=", 1)
            out[n.strip()] = r.strip()
    return out


def load(folder: Path) -> Data:
    folder = Path(folder)
    for name, hint in (("policies.csv", "(Export-ConditionalAccessReview.ps1 writes it)"), ("signins.csv", "(the sign-in log of the period)")):
        if not (folder / name).exists():
            raise FileNotFoundError(f"{folder / name} not found: see docs/data-format.md {hint}")
    d = Data(policies=[], signins=[], settings=_settings(folder / "settings.json"))
    for r in _rows(folder / "policies.csv", POLICY_ALIASES):
        if r.get("name"):
            d.policies.append(Policy(r["name"], state(r.get("state")), items(r.get("include_users")), items(r.get("exclude_users")),
                                     items(r.get("include_apps")), items(r.get("exclude_apps")), items(r.get("client_apps")) or ["all"],
                                     items(r.get("include_locations")), items(r.get("exclude_locations")), items(r.get("grant")),
                                     (r.get("operator") or "OR").upper(), r.get("strength", ""), r.get("session", ""),
                                     parse_dt(r.get("created")), parse_dt(r.get("modified"))))
    for r in _rows(folder / "signins.csv", SIGNIN_ALIASES):
        t = parse_dt(r.get("time"))
        if not t or not r.get("user"):
            continue
        ca = _norm(r.get("ca"))
        d.signins.append(SignIn(t, r["user"], r.get("app", ""), r.get("client", ""), _norm(r.get("interactive")) not in ("no", "false", "0"),
                                r.get("country", ""), r.get("ip", ""), _norm(r.get("status")) in ("success", "0", "ok", ""),
                                "success" if ca == "success" else "failure" if ca == "failure" else "notApplied",
                                "multi" in _norm(r.get("auth")), _results(r.get("policies", ""))))
    d.signins.sort(key=lambda x: (x.time, x.user))
    f = folder / "users.csv"
    if f.exists():
        for r in _rows(f, USER_ALIASES):
            if r.get("upn"):
                d.users.append(User(r["upn"], r.get("type") or "Member", _norm(r.get("enabled")) not in ("no", "false", "0"),
                                    items(r.get("roles")), parse_dt(r.get("last")), yes(r.get("breakglass"))))
    f = folder / "groups.csv"
    if f.exists():
        for r in _rows(f, GROUP_ALIASES):
            if r.get("group"):
                d.groups.setdefault(r["group"], set())
                if r.get("member"):
                    d.groups[r["group"]].add(r["member"].lower())
    f = folder / "locations.csv"
    if f.exists():
        for r in _rows(f, LOCATION_ALIASES):
            if r.get("name"):
                d.locations.append(Location(r["name"], yes(r.get("trusted")), items(r.get("ranges")), items(r.get("countries"))))
    d.sources = {"policies.csv": len(d.policies), "signins.csv": len(d.signins)}
    for name, n in (("users.csv", len(d.users)), ("groups.csv", sum(len(v) for v in d.groups.values())), ("locations.csv", len(d.locations))):
        if (folder / name).exists():
            d.sources[name] = n
    return d
