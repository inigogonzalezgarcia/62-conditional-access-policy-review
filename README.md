# Conditional Access Policy Review

The question for the identity team once a month: do the Conditional Access policies do what everyone thinks they do? It reads every policy in Entra ID and the sign-in log of the last 30 days side by side, and puts together:

- **Baseline:** whether an enabled policy requires MFA for every user and app, blocks legacy authentication, asks admins for a stronger method and covers guests. A report-only policy that would do it is shown, but it does not count.
- **Policies:** report-only policies left for months (with what they would have blocked in the period), disabled ones, policies that target an empty group, and trusted locations that are far too wide.
- **Exclusions and break-glass:** groups excluded from MFA that keep growing, excluded accounts that are disabled or no longer sign in, break-glass accounts that a policy could lock out, and break-glass sign-ins.
- **Sign-in evidence:** successful sign-ins that no enforced policy touched, split into guests, excluded accounts and trusted locations; legacy authentication that still works; admins signing in with one factor.

Every finding has an owner and a due date, the share of sign-ins under an enforced policy is the **score**, coverage comes out **per app**, the choices (fix break-glass, block legacy authentication, clean up exclusions, switch on or delete idle policies, bring admins under the stronger method, cover guests) become **decisions**, and `ca-pack.md` is the page for the identity and security review.

Python 3.10+, standard library only. It runs with fictional demo data out of the box. A read-only PowerShell script exports everything from Microsoft Graph.

It sits next to [27-m365-tenant-governance-review](https://github.com/inigogonzalezgarcia/27-m365-tenant-governance-review), which checks the four Conditional Access basics among the rest of the tenant, and [03-entra-id-hygiene-audit](https://github.com/inigogonzalezgarcia/03-entra-id-hygiene-audit), for the accounts themselves.

![Report generated from the demo data](docs/report.webp)

## Why

Conditional Access drifts quietly. Each change makes sense on the day, and nobody reads the policies and the sign-in log together:

- an exclusion group created for two service accounts ends up with fourteen members, three of them people who left;
- the office is a trusted location, and the range added for the new Wi-Fi is a /10;
- the policy that blocks legacy authentication has been in report-only for three months, while a scanner still sends mail over SMTP AUTH;
- a break-glass account was forgotten when the MFA policy was edited;
- a helpdesk admin is in the exclusion group and signs in to the Azure portal with a password.

The review reads them together against the organisation's baseline and turns them into a short list of decisions. The baseline and limits are in `settings.json`; the rules are in `careview/checks.py`.

## What it checks

| Area | Code | Finding | Severity |
|---|---|---|---|
| Baseline | BASE-MFA, BASE-LEGACY | No enabled policy requires MFA for everyone, or blocks legacy authentication | RED |
| Baseline | BASE-ADMIN, BASE-GUEST | No stronger method for admin roles; no MFA for guests | AMBER |
| Policies | REPORT-ONLY, DISABLED, EMPTY-TARGET | Report-only or disabled for too long; targets an empty group | AMBER |
| Policies | LOCATION-WIDE | An MFA or block policy skips a trusted location that is too wide | AMBER |
| Exclusions and break-glass | EXCLUSION-BROAD, EXCLUSION-STALE | Too many excluded accounts; excluded accounts disabled or idle | AMBER |
| Exclusions and break-glass | BREAKGLASS, BREAKGLASS-USED | A policy applies to a break-glass account; a break-glass account signed in | RED; AMBER |
| Sign-in evidence | NOT-APPLIED | Successful sign-ins with no enforced policy | AMBER (RED if an admin is among them) |
| Sign-in evidence | LEGACY, ADMIN-SINGLE-FACTOR | Legacy clients still signing in; admins with one factor | RED |

The baseline is this tool's example of an organisation's own baseline, not a vendor's or a standard's. [docs/data-format.md](docs/data-format.md) has every rule, column, setting and how the score is calculated.

## Outputs

| File | What |
|---|---|
| `report.html` | Score with its trend, tiles, the baseline, decisions, every finding by area, policies with what they did, exclusions, users with no policy and coverage per app |
| `ca-pack.md` | One page for the identity and security review: result, baseline, decisions, red findings, headlines and policies |
| `baseline.csv`, `policies-review.csv` | Each baseline control and the policy that provides it; each policy with its scope and what it did in the period |
| `exclusions.csv`, `uncovered-users.csv`, `apps.csv` | Every exclusion with stale and break-glass accounts; users with sign-ins no policy touched; coverage and MFA per app |
| `findings.csv`, `actions.csv` | Every finding with severity, owner and due date; the same as actions with a reference and a done column |

## Try it

```bash
git clone https://github.com/inigogonzalezgarcia/62-conditional-access-policy-review.git
cd 62-conditional-access-policy-review
python -m careview demo
```

Open `output/report.html` and `output/ca-pack.md`.

### The demo data

The demo is a made-up insurer, Adatum Insurance, reviewing its Conditional Access on Tuesday 24 November 2026 with the sign-in log of the last 30 days: seven policies, 48 accounts (members, admins, guests, service and kiosk accounts and two break-glass accounts), two named locations and 1,000 sign-ins. The sign-ins are worked out from the policies by a small evaluator, so every result agrees with what the policies say.

Everything is fictional: names, addresses, apps and figures. The problems are placed on purpose:

- **Baseline:** the legacy authentication block has been in report-only since August; guests are excluded from the MFA policy and their own policy is disabled.
- **Policies:** the office trusted location includes a /10 range, so office sign-ins skip MFA; a pilot policy targets an empty group.
- **Exclusions:** the MFA exclusion group has 14 accounts, seven of them disabled or idle; one break-glass account is not excluded from the MFA policy, and it was used on a Saturday.
- **Sign-ins:** 121 successful sign-ins of 33 users went through no enforced policy (74 from the trusted location, 32 by guests, 15 by excluded accounts); a scanner on SMTP AUTH, a CRM sync on IMAP and two phones on Exchange ActiveSync still sign in; a helpdesk admin signs in with a password only.

The result: **RED**; 86.8 % of sign-ins under an enforced policy (2.8 points down on the last review), 37.4 % with MFA; 2 baseline controls missing; 5 red and 8 amber findings and 6 decisions.

## Use it with your own data

1. Export (read-only):
   ```powershell
   .\scripts\Export-ConditionalAccessReview.ps1 -OutputFolder .\data -Days 30 -BreakGlass bg-01@contoso.com, bg-02@contoso.com
   ```
   It uses Microsoft Graph PowerShell with Policy.Read.All, AuditLog.Read.All and Directory.Read.All and changes nothing. The sign-ins come from the beta endpoint, which has the authentication requirement; the last sign-in of each user needs Entra ID P1.
2. Adjust `data/settings.json`: the period, limits and owners ([docs/data-format.md](docs/data-format.md)).
3. Build the outputs:
   ```bash
   python -m careview review data/
   ```

[docs/review-runbook.md](docs/review-runbook.md) has the monthly cycle, how to switch a report-only policy on safely, how to handle exclusion requests and what to keep as evidence.

The exports contain user names, IP addresses and sign-in details. Keep them inside your organisation:

- real files at the top level (`policies*.csv`, `signins*.csv`, `users*.csv`, `groups*.csv`, `locations*.csv`, `settings.json`, `data/`) and the `output/` folder are excluded from Git by `.gitignore`;
- only the fictional files in `sample_data/` are committed.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

GitHub Actions runs them on Python 3.10 and 3.12 on every push, checks that the committed sample data is what the simulator writes, and keeps the demo report and a screenshot as build artifacts.

15 tests: the parsers; a tenant with no findings; a missing baseline with a report-only policy; a country block that is not a legacy block; report-only impact from the sign-in log; disabled and empty-target policies; broad and stale exclusions; break-glass not excluded and used; a wide trusted location; sign-ins with no policy and why; an admin with one factor; other column names and missing files; the demo end to end; demo sign-ins that agree with the policies; and a deterministic demo.

## Next steps

- Run it every month and keep the score as `previous_score`.
- Add the What If results for the accounts that matter most (admins, service accounts, break-glass).
- Compare the policies with last month's export and list what changed, with the change ticket next to it.
- Send the red findings to the identity team's channel on the day of the export.

## Background

Built from my work running Microsoft 365 and Entra ID:

- configuring and managing Conditional Access;
- Global Admin of Microsoft 365, PIM and just-in-time access, and app integration with SAML, SSO and app registrations;
- Exchange Online, Intune device compliance and Microsoft Graph with PowerShell.

Written from scratch with fictional data; no employer data, systems or exports are used.

## Customisation and contact

Want this adapted to your environment? For example:

- your own baseline and naming conventions;
- your sign-in log from Log Analytics or a SIEM instead of Graph;
- What If checks for your critical accounts;
- the pack in your team's wiki or ticketing tool.

Get in touch:

- Website (contact form): [inigogonzalezgarcia.github.io](https://inigogonzalezgarcia.github.io/about.html#contacto)
- LinkedIn: [linkedin.com/in/igonzalez93](https://www.linkedin.com/in/igonzalez93)

## License

MIT
