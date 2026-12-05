# Stage 2000 foundation test report

Validated on Linux with Python 3.12, pytest 8.4.1 and the repository's pinned dependencies. The local suite passed **31 tests**. The run emitted 21 deprecation warnings from Starlette, AnyIO and SQLAlchemy. Python compilation succeeded.

The live smoke test started Uvicorn and a local authorized fixture. It verified ownership, requested and approved assessments, ran assessments, and checked persisted findings, historical comparison, portfolio data, and JSON/SARIF exports. Its reported assessment covered 5 pages with 9 requests, 44 findings and 23 surface records.

Added regressions cover the separation of finding severity from scan status, exclusion of historical/unconfirmed/failed-assessment findings from the risk chart, and rejection of the private-target test setting in production.

The baseline GitHub Actions runs for [main](https://github.com/nexvary/NEXVARY-VScan/actions/runs/34736899035), [PR #10](https://github.com/nexvary/NEXVARY-VScan/actions/runs/34781903188) and [PR #11](https://github.com/nexvary/NEXVARY-VScan/actions/runs/43688527185) passed. The Stage 2000 branch runs the same CI workflow after push.

## Stage 2000 completion increment

- Local Python regression: **53 passed**, 19 deprecation warnings. Application and QA Python files compiled. The live HTTP smoke test passed again with 5 pages, 9 requests, 44 findings and 23 surface records on its local fixture.
- A real local TLS endpoint verified Host and SNI preservation at the approved hostname and rejection of a certificate name mismatch. Unit coverage also verifies allowed-origin/path policy, mixed DNS answer rejection, the no-redirect and no-proxy transport contract, CSRF, single engine claim, session revocation and role-aware browser access.
- PyPI advisory scan originally flagged 26 records across three packages. After updating FastAPI/Starlette, python-multipart and pytest, pip-audit reported **no known vulnerabilities** in the resolved Python requirements. Container OS packages are outside this audit.
- Container image and full Compose stack were exercised from fresh volumes on Debian 13. The local build used the managed proxy CA as a temporary build secret. Verified HTTPS with the local CA, Secure/HttpOnly cookies, health, persisted data after restart, online backup and offline restore. Public certificate issuance and a separate Ubuntu installation are outside this run.
- Visual matrix: **160** screenshots. See [visual QA report](VISUAL-QA-REPORT.md).
- Upgrade and rollback: the baseline `05e3918` image populated an isolated SQLite volume, the updated image created the session table while retaining the existing record, and the baseline image reopened the same volume and retained that record.
- Follow-up deployment checks added to CI: clean installer, local HTTPS and secure cookies, health, restart persistence, online backup and offline restore. The proxy image now pins Caddy 2.11.9 after reviewing upstream advisories. A restore regression verifies that historical login tokens are not restored.
