# Development log

## Stage 2000 intake — 2026-12-05

- GitHub default branch: `main` at `1542c56`. No tags or GitHub Releases were found. The application identifies itself as 1.7.5 / Stage 1750. README still describes 1.2.5.
- Open PRs: #10 at `f696130` (compact dashboard CSS), #11 at `5d559b4` (draft, includes #10, adds authenticated About pages and navigation). Stage 2000 starts at #11. The pull requests remain independently reviewable.
- Reviewed all 14 remote branch tips and compared their ancestry against main. Several historical milestone branches diverge following squash integration. Do not apply them wholesale.
- Existing CI passed on main (#85), PR #10 (#86) and PR #11 (#87). CI compiles Python and runs pytest and a live Uvicorn smoke test. Browser layout and accessibility require separate checks.
- Architecture: FastAPI, Jinja templates and CSS, SQLAlchemy, and SQLite by default. The local passive web assessment engine, ownership verification, approval workflow, risk scoring, scan history, report pages, JSON and SARIF are already present.
- Dashboard risk bars currently use scan status counts and fixed heights. The status chart also uses fixed proportions. Navigation advertises settings/remediation through unrelated pages. Primary navigation and dashboard use text glyphs.
- Enterprise tenant isolation, migrations, production deployment, TLS/DNS intelligence and later roadmap modules are pending. The application loads entire asset and assessment ledgers for the portfolio. Security review must cover shared data access, CSRF, session revocation and whether outbound checks apply to the actual network connection.

## Stage 2000 foundation increment — 2026-12-05

- Tested: dashboard charts now use database-backed assessment status and confirmed finding counts. Finding counts represent the latest completed assessment per asset, consistent with the portfolio score baseline.
- Tested: navigation links point to implemented pages, and the approval and audit work area appears in the administrator's navigation.
- Implemented: one icon registry serves eight local Microsoft Fluent Emoji Color SVGs. See the asset license inventory and retained upstream notice.
- Tested: production startup fails when private test targets are enabled, before database initialization.
- Pending for the Stage 2000 exit gate: end-to-end hardening of outbound traffic, CSRF and session controls, reproducible Docker installation/upgrade/rollback, complete Arabic RTL and light theme, visual checks with populated data across all routes, deployment qualification and dependency review. Tenant isolation and subsequent milestone capabilities also remain open.
- Version remains 1.7.5. See the test and visual QA reports for the checks covered by this increment.

## Stage 2000 completion increment — 2026-12-05

- Continued on the existing Stage 2000 branch and confirmed PR #10 and draft PR #11 remain in PR #12's ancestry. The draft remains the review surface.
- Unified outbound verification and assessment through a direct, address-pinned transport with verified TLS hostname, approved scheme/host/port/path, private and metadata address rejection, bounded reads and manual redirect handling. The scanner claims each eligible approval atomically.
- Added form CSRF protection and expiring, database-backed login sessions with logout revocation and legacy default-password rotation in production. Shared data within this single-instance deployment remains a Stage 2000 security review item.
- Added persistent Arabic/English presentation, light and dark themes, six additional local MIT icons, and an isolated populated browser QA matrix. Evidence is displayed in its original language.
- Built a Docker/Compose HTTPS deployment and exercised restart persistence and SQLite backup/restore. Resolved the Python advisory findings observed by pip-audit.
- Added the Stage 2500 engine study and feature evidence matrix. No new assessment engines were integrated. Version remains 1.7.5 while the security and deployment gates listed in FEATURE-PARITY.md are reviewed.
- Follow-up: verified previous-image upgrade and rollback with persistent data. Pinned the updated Caddy image, added installer/lifecycle checks to the Ubuntu CI job, and ensured SQLite restore invalidates historical browser sessions.
- Follow-up review found historical cookie values in scanner evidence. Current collection stores only attribute names, and HTML/JSON views redact existing evidence at read time. Added Arabic report translations for built-in finding prose while preserving source evidence.

## Stage 2000 acceptance follow-up

- Added a standalone offline sanitization operation that produces a new SQLite copy, drops sessions and removes known historical cookie and client-side secret evidence. Original backups remain unchanged.
- Added HSTS, a public HTTPS staging acceptance command and Compose-level checks for internal DNS, loopback, metadata and out-of-scope lookups.
- Localized dynamic scanner diagnoses and replaced the sign-in CSS radar with the existing licensed multicolor antenna asset. Added a visible keyboard-focus regression to the populated browser sweep.
- Track production verification and the RC decision in RELEASE-CHECKLIST.md. The existing engine review remains the basis for Stage 2500.
- Triaged the Debian image snapshot and applied all five published fixes identified below the installed package versions. Added runtime fixed-version assertions to clean-install CI.
