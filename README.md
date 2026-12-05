# NEXVARY VScan

NEXVARY VScan is a self-hosted platform for authorized defensive web assessments. The current application identifies itself as **1.7.5 / Stage 1750**. Stage 2000 development is tracked in the [development log](DEVELOPMENT-LOG.md).

## Run locally

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765/login`. For local development, the default account is `admin` with password `ChangeMe123!`. The application stores data in SQLite by default. Run the setup from the repository root.

## Assessment workflow

Register an asset, verify its ownership, request an assessment, and obtain administrator approval before running it. The built-in engine reviews HTTP security configuration and records passive technology and application surface signals. Completed assessments provide findings, historical comparisons, an HTML report, and JSON and SARIF exports.

The dashboard reports approval and assessment status independently from the confirmed findings in each asset's latest completed assessment.

## Tests

```bash
python -m pytest -q
python smoke_test.py
```

The smoke test runs Uvicorn and a local authorized test fixture. See the [production checklist](docs/PRODUCTION_CHECKLIST.md) for environment settings and the [development log](DEVELOPMENT-LOG.md) for remaining release requirements.

## Docker and HTTPS

Run `./deploy/install.sh` from the repository root to generate first-run credentials and start the Compose stack. The default endpoint is local HTTPS. See [Deployment](DEPLOYMENT.md) for certificate trust, persistent storage, backup, restore and rollback.

The browser preference form persists Arabic or English and the light or dark theme. Report structure follows the language preference, while stored evidence retains its source language. Review [Stage 2000 acceptance evidence](FEATURE-PARITY.md), [test results](TEST-REPORT.md) and the [engine integration study](ENGINE-INTEGRATIONS.md).

For isolated data migration and public HTTPS readiness, see [Security](SECURITY.md) and the [release acceptance checklist](RELEASE-CHECKLIST.md).
