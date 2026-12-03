# AuthShield AI — Stage 3

## Login event ingestion

`POST /api/v1/events/login` authenticates an active application's Bearer key, validates the JSON body, normalizes IP addresses and timestamps, and stores the event under that application. `(application_id, event_id)` is unique; an identical replay returns `200 duplicate`, while reusing an ID for different data returns `409`. Event insertion, rule detection, model detection and alert updates run in one SQLAlchemy transaction. Invalid events and duplicate IDs do not run detection. API keys are stored as SHA-256 hashes and shown only at creation/rotation.

## Rule detection

Thresholds live in `app/detection/brute_force.py` and are shown read-only at `/rules`:

| Rule | Window | Threshold | Group |
| --- | --- | --- | --- |
| Same-IP failure burst | 60 seconds | 10 failed logins | Company, application, source IP |
| User spraying | 60 seconds | 10 failures, 5 usernames | Company, application, source IP |
| Same username targeted | 60 seconds | 10 failed logins | Company, application, username, across IPs |

Successful logins do not count. Open alerts are updated within their rule group. The ingestion transaction writes the application row before detection; SQLite serializes writers to the same database. Under write contention SQLite can return a busy error and the full transaction is rolled back; open alert groups do not have a database-level unique constraint.

## Random Forest and hybrid score

- `app/ai/features.py` derives failed and successful counts, failure ratio, attempts per minute and distinct username count from recent event windows.
- `app/ai/synthetic_data.py` creates explicitly labelled synthetic normal and brute-force samples. Live login records are never used for training.
- `app/ai/train.py` trains and stores `instance/models/brute_force_rf.joblib`; `app/ai/predict.py` loads it optionally. Missing or incompatible artifacts leave ingestion and rules working.
- `app/ai/evaluate.py` evaluates separately generated labelled synthetic data and reports accuracy, precision, recall, F1 and confusion matrix. These results describe synthetic data, not production performance.
- `/ai-model` evaluates the loaded model against a separate deterministic synthetic evaluation set and displays the returned metrics and confusion matrix. It reports “not evaluated” when no artifact is available; no fixed metric values are embedded in the page.
- `app/ai/explain.py` uses SHAP TreeExplainer on the same Random Forest. Every `predict_event` result carries a class-probability explanation when SHAP is available; SHAP failures do not cancel the prediction. `/ai-model` separates a global mean-absolute SHAP summary over a separate labeled synthetic reference set from a local explanation of the latest event scoped to the signed-in organization. SHAP values are probability contributions, not the 0–100 risk score.
- The model page reports training metadata when present in the model artifact. Artifacts created by older trainer versions may not include row counts; the page says so instead of inferring them.
- CIC-IDS2017 is not part of the live model. Its FTP-Patator and SSH-Patator examples are labeled network flows with CICFlowMeter traffic fields, not application login-event counts or usernames. No dataset files are present in the project, no large download was attempted, and no experimental CIC model or result is claimed. A local file can be pointed to with `AUTHSHIELD_CICIDS2017_PATH`; it still requires a separately implemented and evaluated flow model.
- ML classification stays separately visible as `ML: Random Forest`. The alert risk score is a 0–100 triage score based on rule evidence. Model probability is stored/displayed separately and can adjust an existing score by at most 12 points; probability is not itself a risk score.

Train and evaluate with:

```bash
python -m app.ai.train
python -m app.ai.evaluate
```

## SOC tools

- `/alerts` lists only alerts belonging to the signed-in administrator's organization and its applications. Status transitions are `open`, `investigating` and `resolved`, protected by login, role checks, tenant filtering and CSRF.
- `/reports` gives a company-scoped event summary for a selected period up to 90 days. CSV export is tenant-scoped, capped at 50,000 rows and protects spreadsheet formula cells.
- `/ip-management` stores company-scoped IP watch/blocklist records. These are AuthShield administrative records only; they do not update a firewall or block network traffic.
- `/rules` describes active rule thresholds; `/ai-model` reports whether an optional model artifact is available.
- `/settings` lets the signed-in organization administrator update their own display name and email. It reports real cookie/CSRF configuration, database/model/ingestion/integration status and clearly labels unsupported notification delivery and demo-process monitoring. No email notification preference is stored because no notification service exists.
- `/` groups real company events into 24 UTC hour buckets, displays Istanbul-local labels, refreshes every five seconds and uses an in-browser canvas renderer so the graphs do not depend on a chart CDN. Empty periods show an explicit message.

## Database upgrade

Existing v4 databases need the additive, backed-up migration before deploying code that reads `risk_score` or `managed_ips`:

```bash
python migrate_v5.py
```

The migration makes a timestamped SQLite backup, adds alert risk/probability columns and index, creates the company-scoped `managed_ips` table and index, and checks foreign-key and database integrity. Existing alerts receive a starting score from their existing severity. Fresh databases create the current schema at startup.

## Local demo

`demo_app` binds only to loopback and sends actual HTTP login events to AuthShield. Configure its API key with the `AUTHSHIELD_API_KEY` environment variable; do not put keys in source code. The demo must target an AuthShield endpoint on loopback and should use only fake credentials. See [demo_app/README.md](../demo_app/README.md) for startup instructions.
