# Running the Conditional Access review

## Every month

1. Export with `scripts/Export-ConditionalAccessReview.ps1 -OutputFolder .\data -Days 30 -BreakGlass <the break-glass UPNs>` (read-only).
2. Run `python -m careview review data --out output` and open `output/report.html`.
3. Fix the red ones first: a break-glass account that a policy can lock out is a fix for today.
4. Take `ca-pack.md` to the identity and security review; each decision gets an owner and a date.

## Before switching a report-only policy on

1. Look at its row in the Policies table: *Would block* is how many sign-ins it would have stopped in the period.
2. Open `signins.csv` and filter on `<policy>=reportOnlyFailure`: those are the users and apps to fix or to exclude on purpose.
3. Switch it on in a quiet window with the break-glass accounts excluded, and run the review again a week later.

## When an exclusion is asked for

- Exclude a person only with an owner, a reason and an end date, in a group made for that policy.
- Never exclude a whole department or a trusted location to make a ticket go away: the NOT-APPLIED finding is where that shows up.

## What to keep as evidence

The pack, the CSVs and the export of the month, stored where the identity team keeps its reviews.
