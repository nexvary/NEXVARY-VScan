# Stage 2000 foundation test report

Validated on Linux with Python 3.12, pytest 8.4.1 and the repository's pinned dependencies. The local suite passed **31 tests**. The run emitted 21 deprecation warnings from Starlette, AnyIO and SQLAlchemy. Python compilation succeeded.

The live smoke test started Uvicorn and a local authorized fixture. It verified ownership, requested and approved assessments, ran assessments, and checked persisted findings, historical comparison, portfolio data, and JSON/SARIF exports. Its reported assessment covered 5 pages with 9 requests, 44 findings and 23 surface records.

Added regressions cover the separation of finding severity from scan status, exclusion of historical/unconfirmed/failed-assessment findings from the risk chart, and rejection of the private-target test setting in production.

The baseline GitHub Actions runs for [main](https://github.com/nexvary/NEXVARY-VScan/actions/runs/34736899035), [PR #10](https://github.com/nexvary/NEXVARY-VScan/actions/runs/34781903188) and [PR #11](https://github.com/nexvary/NEXVARY-VScan/actions/runs/43688527185) passed. The Stage 2000 branch runs the same CI workflow after push.
