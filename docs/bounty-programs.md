# Bounty target research — web/API automation fit

Researched: 2026-12-05. This is policy research, not authorization. Re-check the
program page before testing; policies and scopes change.

The harness is an automated web/API tester. The deciding question is not just
"does it pay for XSS/SSRF/CSRF?" but "does the program allow automated tools,
and is there a test environment?".

## Shortlist

| Program | Platform | Scope | Classes | Automation | Test env | Reward | Fit |
|---|---|---|---|---|---|---|---|
| **Syfe** | HackerOne | `syfe.com`, `api.syfe.com`, `alfred.syfe.com`, `mark8.syfe.com`, UAT web + API | fintech web/API, auth, IDOR, injection, CSRF, XSS | Automation **not allowed on production**; explicitly says use the test environment for scanning/fuzzing | **Yes**: `uat-bugbounty.nonprod.syfe.com`, `api-uat-bugbounty.nonprod.syfe.com` | $50–$1,500 | **Best automation fit** |
| **Honeycomb** | Self-hosted policy | `ui.honeycomb.io`, `api.honeycomb.io` | XSS, CSRF, SQLi, authz, RCE | Automated tooling allowed if it does not generate excessive traffic | No; own trial account | not confirmed in scrape | Good small web/API fit |
| **GitHub** | HackerOne | `github.com` and subdomains (exclusions listed) | broad web/API, authz, XSS, CSRF | Automated tools allowed if traffic is not excessive | No; own account | high, competitive | Fallback; high competition |
| **Box** | HackerOne | Box/SignRequest assets per scope | SSRF, XSS, CSRF, SQLi, XXE, IDOR | not confirmed; assume low-rate/manual | test accounts per policy | $150–$5,000 | Good if automation allowed |
| **HubSpot** | HackerOne | HubSpot web/API | auth, XSS, API, logic | not confirmed | trial account + API key | varies | Good if automation allowed |
| **Basecamp / HEY** | HackerOne | Basecamp/HEY web + apps | auth, access control, CSRF, injection | not confirmed | own accounts | $100–$10k | Good but policy check needed |

## Excluded for this harness

These are good programs, but their policies ban automated scanners, so running
this harness against them would violate the rules:

- **Statuspage** (Bugcrowd): free researcher account, SSRF/XSS/CSRF in scope, but
  "The use of Automated scanners is strictly prohibited".
- **TRM Labs / Chainabuse** (Bugcrowd): staging web + API and self-registration,
  but "Automated testing using tools such as scanners" is an action to avoid and
  automated-tool reports are ineligible.
- **Magic Apps / Atlassian Marketplace** (Bugcrowd): self-provisioned
  `bugbounty-test-<user>.atlassian.net` instance, SSRF/XSS/CSRF in scope, but
  "Use of any automated tools/scanners is strictly prohibited".
- **Braze** (HackerOne): dedicated bounty staging cluster, but "No automated
  scanners... including large scale/noisy AI powered scans".
- **Piwik PRO**: already reported (F-01/F-02); do not duplicate.

## Recommendation

**Primary: Syfe.** It is the only shortlisted program that explicitly provides a
UAT web/API environment and directs automated testing there instead of
production. Findings must still be reproducible on production, so treat the UAT
as the scanning ground and confirm impact manually.

Requirements before starting:

1. HackerOne account with access to the program and `@wearehackerone.com` alias.
2. Claim the UAT credentials from the HackerOne Credentials section (the program
   will not send them by email).
3. Confirm the current scope and exclusions on the program page.
4. Keep the rate at 2–5 rps; no DoS, no state destruction, only accounts you own.
5. Reproduce any UAT finding on production using only non-destructive steps and
   the `X-HackerOne-Research: <handle>` header.

Draft scope once credentials/scope are confirmed:

```yaml
engagement: syfe-uat
in_scope:
  - "uat-bugbounty.nonprod.syfe.com"
  - "api-uat-bugbounty.nonprod.syfe.com"
max_rps: 3
assessment:
  type: bounty
  client: Syfe
  authorization: "HackerOne syfe_bbp; UAT test credentials"
  methodology:
    - OWASP-WSTG
    - OWASP-API-Top10
```

Start with read-only modules: `cors`, `csrf` (passive), `xss_context`,
`dom_xss`, `ssrf_proof` only against confirmed URL-fetching endpoints. Do not
enable state-changing modules until the policy and account ownership are clear.

**Secondary: Honeycomb** if Syfe eligibility/credentials are unavailable. It is
small, web/API-focused, and allows automation that is not excessive, but it has
no dedicated test environment and the reward table needs confirmation.

**Fallback: GitHub** only if you want a large, highly competitive scope. It
allows automated tools at low volume but explicitly bans excessive traffic.

## Sources

- Syfe HackerOne policy: <https://hackerone.com/syfe_bbp>
- Syfe scope: <https://hackerone.com/syfe_bbp/policy_scopes>
- Honeycomb policy: <https://docs.honeycomb.io/security-compliance/bug-bounty-program/>
- GitHub policy: <https://hackerone.com/github>
- Statuspage: <https://bugcrowd.com/statuspage>
- TRM Labs: <https://bugcrowd.com/engagements/trm-labs-public-mbb>
- Magic Apps: <https://bugcrowd.com/engagements/magic-apps>
- Braze: <https://hackerone.com/braze_inc>
- Program index: <https://bugbounty.fyi/programs>
