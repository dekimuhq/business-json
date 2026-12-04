# Security policy

This is the coordinated vulnerability disclosure policy for this repository and the packages published from it.

## Reporting a vulnerability

Please **do not open a public issue or pull request** for a suspected vulnerability.

Email **security@dekimu.com** with:

- what the issue is and which version or commit it affects;
- the steps to reproduce it (see [Report quality](#report-quality));
- your assessment of the impact;
- whether you plan to publish your own write-up, and when.

You should get a human acknowledgement within **3 business days**.

## What happens next

- We confirm the issue, agree on severity with you, and prepare a fix privately.
- We publish a patched release and a security advisory together, and tell you before they go out.
- Disclosure follows a **90-day window** from the day we acknowledge your report. If we need more time we ask before day 75; we do not extend on our own. After 90 days you are free to publish.
- We credit reporters in the advisory or changelog unless you ask us not to. We do not run a bug bounty.

## Report quality

Reports are read by people, so each one needs to be worth a person's time.

- **A reproducible proof of concept is required.** Give the exact version or commit, the steps or a minimal script, what you expected and what happened. A report we cannot reproduce cannot be fixed.
- **AI-assisted research is welcome; unverified output is not.** If a tool or a language model found the issue, you still have to run the proof of concept yourself and confirm it works before you send it.
- **No bulk or unvalidated scanner output.** Raw reports from scanners, dependency checkers or model-generated lists of "possible issues" are closed without a reply. Send one validated issue per report.
- **Theoretical findings need a realistic attack path.** "This pattern is usually unsafe" is not a vulnerability; "this input from this attacker causes this effect here" is.
- Reports that look fabricated, or that repeat unvalidated claims after we have asked for a proof of concept, may be ignored from then on.

## Scope

In scope: the code in this repository and the packages published from it, in their latest released version.

Out of scope:

- vulnerabilities in third-party dependencies (report them upstream; we track and update);
- denial of service by sheer volume, social engineering, and physical attacks;
- missing hardening that has no demonstrated impact.

## Supported versions

Security fixes are made for the latest released version and ship as a patch release.
