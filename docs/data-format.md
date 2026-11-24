# Data format

Five CSV files and a settings file in one folder. Comma or semicolon, UTF-8 or UTF-16. Column names are forgiving: the
names in brackets are also accepted, including the Microsoft Graph property names. `policies.csv` and `signins.csv` are
required; without `users.csv`, `groups.csv` and `locations.csv` the checks that need them have nothing to look at.
`scripts/Export-ConditionalAccessReview.ps1` writes all five (read-only).

## policies.csv

| Column | Meaning |
|---|---|
| Policy (DisplayName) | Policy name |
| State | `enabled`, `disabled` or `enabledForReportingButNotEnforced` (report-only) |
| IncludeUsers, ExcludeUsers | Separated by `;`: `All`, `Guests` (or `GuestsOrExternalUsers`), `group:<name>`, `role:<name>` or a UPN |
| IncludeApps, ExcludeApps | `All`, `Office365` or app names |
| ClientApps (ClientAppTypes) | `all`, `browser`, `mobileAppsAndDesktopClients`, `exchangeActiveSync`, `other` |
| IncludeLocations, ExcludeLocations | Named location names, or `All` |
| Grant (BuiltInControls) | `block`, `mfa`, `compliantDevice`, `domainJoinedDevice`, … |
| Operator | `OR` or `AND` |
| AuthStrength | Authentication strength name, if any |
| Created, Modified | Dates |

## signins.csv

| Column | Meaning |
|---|---|
| Time (CreatedDateTime) | When |
| User (UserPrincipalName) | Who |
| App (AppDisplayName) | Which app |
| ClientApp (ClientAppUsed) | Browser, Mobile Apps and Desktop clients, Exchange ActiveSync, IMAP4, Authenticated SMTP, … |
| Interactive (IsInteractive) | `yes` or `no` |
| Country, IP | Location of the sign-in |
| Status | `success` or `failure` |
| CAStatus (ConditionalAccessStatus) | `success`, `failure` or `notApplied` |
| Auth (AuthenticationRequirement) | `singleFactorAuthentication` or `multiFactorAuthentication` |
| Policies | The result of each policy: `<policy>=<result>` separated by `;` (`success`, `failure`, `notApplied`, `reportOnlySuccess`, `reportOnlyFailure`, …) |

## users.csv, groups.csv, locations.csv

| File | Columns |
|---|---|
| users.csv | User (UPN), Type (Member or Guest), Enabled, Roles (`;`), LastSignIn, BreakGlass (`yes` for emergency access accounts) |
| groups.csv | Group, Member (one row per member; a group with no members keeps one row with an empty member) |
| locations.csv | Location, Trusted, Ranges (CIDR, `;`), Countries (`;`) |

## settings.json

| Setting | Default | Meaning |
|---|---|---|
| organisation | | Name in the title |
| review | now | When the review runs |
| days | 30 | Sign-in period looked at |
| report_only_days | 30 | Report-only longer than this needs a decision |
| disabled_days | 90 | Disabled longer than this: delete or document |
| exclusion_max | 10 | Accounts excluded from a policy through one group |
| stale_days | 90 | An excluded account with no sign-in for this long |
| wide_prefix | 16 | A trusted IPv4 range wider than this prefix |
| score_amber, score_red | 98, 95 | Coverage below these turns the result amber or red |
| previous_score | | Last review's coverage, for the trend |
| owners | | `identity`, `security` and `messaging` |

## The baseline

The four controls are this tool's example of an organisation's baseline, not a requirement of any standard or vendor.
A control is met when an **enabled** policy provides it; a report-only policy that would provide it is shown next to it.

| Code | Met when an enabled policy… |
|---|---|
| BASE-MFA | targets all users and all apps and requires MFA or an authentication strength |
| BASE-LEGACY | targets all users, has no location condition and blocks the `exchangeActiveSync` and `other` client types |
| BASE-ADMIN | targets one or more directory roles and requires an authentication strength |
| BASE-GUEST | requires MFA for guests, in its own policy or in an all-users policy that does not exclude them |

## The other checks

| Code | When | Severity |
|---|---|---|
| REPORT-ONLY | Report-only for more than `report_only_days`; says what it would have blocked in the period | AMBER |
| DISABLED | Disabled for more than `disabled_days` | AMBER |
| EMPTY-TARGET | Targets a group with no members | AMBER |
| LOCATION-WIDE | An MFA or block policy skips a trusted location wider than `/wide_prefix` or made of countries | AMBER |
| EXCLUSION-BROAD | A group excluded from a policy has more than `exclusion_max` accounts | AMBER |
| EXCLUSION-STALE | Excluded accounts disabled or with no sign-in for `stale_days` | AMBER |
| BREAKGLASS | An enabled policy with controls applies to a break-glass account | RED |
| BREAKGLASS-USED | A break-glass account signed in during the period | AMBER |
| NOT-APPLIED | Successful interactive sign-ins with no enforced policy, split into guests, excluded accounts and trusted locations | RED with admins, AMBER otherwise |
| LEGACY | Successful sign-ins with legacy clients | RED |
| ADMIN-SINGLE-FACTOR | Interactive admin sign-ins with a single factor | RED |

## The score

Successful interactive sign-ins (break-glass accounts left out) where at least one enabled policy applied and was
satisfied, out of all of them. The MFA rate is the share of the same sign-ins that used more than one factor.
