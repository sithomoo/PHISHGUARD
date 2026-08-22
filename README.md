# PHISHGUARD — Smart Phishing Detection & SOC Intelligence Platform

PHISHGUARD is a defensive security platform for analyzing suspicious URLs and identifying phishing indicators through layered URL intelligence, DNS and WHOIS enrichment, TLS inspection, redirect analysis, infrastructure telemetry, content inspection, reputation signals, and machine-learning heuristics.

The project presents scan results through a SOC-inspired dashboard and preserves authenticated scan reports on the server for controlled retrieval. It is intended for **authorized defensive analysis, education, research, and security operations workflows**.

> **Responsible-use notice:** Scan only websites and infrastructure that you own or have explicit permission to assess. PHISHGUARD is a defensive analysis tool and must not be used for unauthorized testing, credential theft, evasion, exploitation, or disruption.

## Features

### Layered phishing analysis

PHISHGUARD correlates multiple signals instead of relying on a single indicator. The active inspection stack can include:

- URL structure, lexical patterns, obfuscation, suspicious schemes, and IP-based targets.

- SSL/TLS protocol and certificate telemetry, including issuer and expiry information.

- DNS A and AAAA resolution with bounded resolver timeouts.

- WHOIS domain metadata, registrar information, creation date, and approximate domain age.

- Redirect-chain inspection with a maximum redirect limit.

- Infrastructure enrichment, including resolved address, server metadata, hosting hints, and approximate location when available.

- HTML content analysis for suspicious forms, iframes, scripts, login language, and other phishing-related signals.

- Optional threat-reputation and advanced-analysis modules when their integrations are configured.

- Machine-learning and heuristic risk analysis that combines extracted features into an interpretable decision.

### SOC-style result dashboard

The dashboard provides a dark cyber-operations interface with risk cards, severity badges, module telemetry, threat-breakdown visualizations, infrastructure details, indicators of compromise, and remediation recommendations. Safe results are explicitly presented as clean rather than being shown as an empty zero-risk chart.

### Authentication and multi-user access

Users can register, log in, scan URLs, view their results, and download reports. Scan records are associated with the authenticated user’s database ID. Report retrieval requires both the opaque scan identifier and the current user ID, preventing one account from accessing another account’s scan history.

### Security hardening

The application includes the following defensive controls:

- Environment-backed `SECRET_KEY` with startup failure when no sufficiently strong key is configured.

- Flask-WTF CSRF protection for state-changing requests.

- POST-only, CSRF-protected logout.

- Session clearing during login and logout to reduce session-fixation risk.

- HttpOnly and SameSite session cookies, with HTTPS-only cookie configuration available through environment variables.

- SQLAlchemy ORM queries for user and scan-record access rather than interpolated SQL.

- Centralized SSRF protection that blocks localhost, loopback, private, link-local, reserved, metadata, carrier-grade NAT, and other non-global targets.

- Bounded DNS, WHOIS, TLS, HTTP, and redirect operations.

- Response headers including clickjacking protection, MIME-sniffing protection, and a strict referrer policy.

- Server-side scan-result storage instead of placing complete result payloads in client-side session cookies.

- Automatic HTML escaping through Jinja templates, with the only intentional JSON-safe embedding limited to the Chart.js data payload.

## Technology stack

| Layer | Technologies |
| --- | --- |
| Backend | Python, Flask, Flask-Login, Flask-WTF |
| Persistence | SQLAlchemy, Flask-SQLAlchemy, SQLite locally, PostgreSQL-compatible deployment configuration |
| Detection | Rule-based URL analysis, DNS, WHOIS, TLS, redirect, infrastructure, content, reputation, and ML modules |
| Machine learning | scikit-learn and joblib-compatible model support |
| Frontend | Jinja2 templates, responsive CSS, JavaScript, Chart.js |
| Reports | ReportLab PDF generation |
| Production serving | Gunicorn, WSGI |
| Hosting options | PythonAnywhere, Render, or another compatible WSGI host |

## Project structure

```
PHISHGUARD/
├── auth/                       # Registration, login, logout, and authentication blueprint
│   └── authentication.py
├── database/                   # SQLAlchemy models and database package exports
│   ├── __init__.py
│   └── models.py
├── engine/                     # Optional or extended detection-processing components
├── ml/                         # Feature extraction and machine-learning risk logic
├── scanner/                    # URL, DNS, TLS, WHOIS, redirect, content, and infrastructure scanners
│   ├── network_utils.py        # Central SSRF validation, DNS caching, and timeout policy
│   ├── scan_engine.py          # Scanner orchestration and fail-safe module execution
│   └── ...
├── static/                     # CSS, JavaScript, and visual assets
├── templates/                  # Jinja2 HTML templates
├── app.py                      # Flask application factory-free entrypoint and routes
├── config.py                   # Environment-backed configuration
├── extensions.py               # Canonical SQLAlchemy extension instance
├── wsgi.py                     # PythonAnywhere and generic WSGI entrypoint
├── Procfile                   # Gunicorn process declaration for Render-compatible hosts
├── requirements.txt            # Python dependencies
└── README.md                  # Project documentation
```

## Requirements

Use Python 3.11 or newer where supported by the selected hosting provider. The project also requires the system and Python dependencies listed in `requirements.txt`.

For a local installation, ensure that Git and Python are available:

```bash
git --version
python --version
```

## Local installation

Clone the repository and enter the project directory:

```bash
git clone https://github.com/sithomoo/PHISHGUARD.git
cd PHISHGUARD
```

Create and activate a virtual environment:

### Linux and macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Windows PowerShell

```
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Install the dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Environment configuration

Create a local `.env` file in the project root. The file is ignored by Git and must never be committed.

```
SECRET_KEY=replace_with_a_random_secret_at_least_32_characters_long
FLASK_DEBUG=0
SESSION_COOKIE_SECURE=false
REMEMBER_COOKIE_SECURE=false
DATABASE_URL=sqlite:///instance/smart_phishing.db
APP_DATA_DIR=instance
NETWORK_TIMEOUT_SECONDS=5
REQUEST_TIMEOUT=5
MAX_URL_LENGTH=2048
MAX_SCAN_REQUESTS=10
```

Generate a strong secret with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48 ))"
```

For local HTTP development, `SESSION_COOKIE_SECURE=false` is required so cookies can be sent over HTTP. When deploying behind HTTPS, change both secure-cookie settings to `true`.

The default SQLite database is stored in the project’s writable `instance/` directory. The database location can be changed with `APP_DATA_DIR` or `DATABASE_URL`.

## Running locally

Start the Flask development server:

```bash
python app.py
```

Open the application at:

```
http://127.0.0.1:5000/
```

For a production-like local run with Gunicorn on Linux or macOS:

```bash
gunicorn app:app
```

Do not use Flask’s development server as the public production server.

## Typical usage

1. Open the application and create an account through the registration page.

1. Sign in with the registered username or email address.

1. Enter an authorized public HTTP or HTTPS URL in the URL scanner.

1. Review the verdict, safety score, module cards, technical telemetry, and recommendations.

1. Download the authenticated PDF security report when required.

1. Sign out using the CSRF-protected **Terminate session** action.

PHISHGUARD intentionally rejects targets that resolve to local or non-public address ranges. This behavior protects the host environment and prevents the application from becoming an SSRF proxy.

## PythonAnywhere deployment

PythonAnywhere provides a straightforward WSGI deployment path for this Flask project. The repository includes `wsgi.py` and a full guide in [`PYTHONANYWHERE_DEPLOYMENT.md`](PYTHONANYWHERE_DEPLOYMENT.md).

The abbreviated workflow is:

```bash
cd ~
git clone https://github.com/sithomoo/PHISHGUARD.git
cd ~/PHISHGUARD
mkvirtualenv --python=/usr/bin/python3.13 phishguard-venv
workon phishguard-venv
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
mkdir -p ~/PHISHGUARD/instance
chmod 700 ~/PHISHGUARD/instance
```

In the PythonAnywhere Web tab, create a **Manual configuration** web app, select the same Python version, set the virtualenv, and configure the WSGI file as follows. Replace `yourusername` with the PythonAnywhere account name:

```python
import sys

project_path = "/home/yourusername/PHISHGUARD"
if project_path not in sys.path:
    sys.path.insert(0, project_path )

from wsgi import application
```

Set a strong `SECRET_KEY`, set `FLASK_DEBUG=0`, configure the SQLite path under `/home/yourusername/PHISHGUARD/instance/`, save the WSGI file, and click **Reload**. See [`PYTHONANYWHERE_DEPLOYMENT.md`](PYTHONANYWHERE_DEPLOYMENT.md) for the complete procedure.

## Render or other Gunicorn deployment

The repository includes a `Procfile` with:

```
web: gunicorn app:app
```

A compatible deployment service should use:

```
Build command: pip install -r requirements.txt
Start command: gunicorn app:app
```

For a multi-user public deployment, configure a managed PostgreSQL database through `DATABASE_URL` rather than relying on a local SQLite file on an ephemeral filesystem. Set:

```
SECRET_KEY=<strong_random_secret>
DATABASE_URL=<managed_database_connection_url>
SESSION_COOKIE_SECURE=true
REMEMBER_COOKIE_SECURE=true
FLASK_DEBUG=0
```

See [`RENDER_DEPLOYMENT.md`](RENDER_DEPLOYMENT.md) for the Render-specific deployment guide and production caveats.

## Security considerations

PHISHGUARD should be deployed only for authorized defensive use. Before exposing it publicly, confirm the following:

- A unique production `SECRET_KEY` is configured through the hosting provider’s secret-management interface.

- Debug mode is disabled.

- HTTPS is enabled and secure cookie flags are set to `true`.

- A persistent database is configured for multi-user scan history.

- Registration and scan endpoints have appropriate rate limiting at the hosting or reverse-proxy layer.

- External scanner calls remain bounded by the centralized timeout policy.

- Logs do not contain passwords, session cookies, database credentials, or unnecessary sensitive scan payloads.

- Dependencies are updated and reviewed regularly.

- Only permitted public targets are scanned.

No security tool can guarantee that every vulnerability has been eliminated. Run a fresh dependency audit, static analysis, and deterministic integration test suite before production use.

## Testing and verification

Compile all Python files:

```bash
python -m compileall -q .
```

Check installed dependency consistency:

```bash
python -m pip check
```

If the repository includes test modules, run them with:

```bash
python -m unittest discover -v
```

For deterministic production assurance, add mocked tests for DNS, WHOIS, HTTP, TLS, redirects, timeouts, malformed URLs, CSRF rejection, authentication, user-scoped report access, and logout invalidation.

## Troubleshooting

### The application fails during startup because `SECRET_KEY` is missing

Set `SECRET_KEY` in `.env` locally or in the hosting provider’s environment settings. It must contain at least 32 characters.

### The site returns a 502 or 504 on PythonAnywhere

Check the PythonAnywhere error log and verify that the WSGI file uses the correct absolute project path, imports `from wsgi import application`, and points to the same Python version as the configured virtualenv. Ensure `app.run()` is protected by `if __name__ == "__main__":`.

### Login works locally but not in production

Confirm that the site is served over HTTPS, `SESSION_COOKIE_SECURE=true` is configured, the browser accepts cookies, and the host’s clock and domain configuration are correct. Also verify that every state-changing form includes a CSRF token.

### Scan history disappears after deployment

A local SQLite file on an ephemeral filesystem is not suitable for durable cloud deployment. Configure a persistent managed PostgreSQL database through `DATABASE_URL`, or use a hosting plan with persistent storage.

### A scan is blocked

PHISHGUARD blocks localhost, private networks, link-local addresses, cloud metadata endpoints, carrier-grade NAT, reserved addresses, and targets that do not resolve to a globally routable address. This is an intentional SSRF defense.

## Project status

PHISHGUARD is an academic and defensive security project focused on phishing detection, URL intelligence, and SOC-style reporting. It is suitable for continued development, classroom demonstration, controlled research, and authorized defensive workflows.

## Contributing

Contributions are welcome when they improve defensive detection, reliability, accessibility, documentation, testing, or secure deployment.

Before submitting a pull request:

1. Keep secrets and local databases out of commits.

1. Preserve CSRF, authentication, SSRF, and user-authorization controls.

1. Add or update deterministic tests for changed behavior.

1. Run syntax checks and dependency validation.

1. Document configuration changes and migration requirements.

1. Use clear commit messages and keep changes focused.

## License

Add the project’s chosen license file before publishing the repository for reuse. If no license is present, the repository remains copyrighted by its author and others should not assume permission to copy, modify, or redistribute the code.

## Author and repository

**Developer:** Zaha Iman**Repository:** [github.com/sithomoo/PHISHGUARD](https://github.com/sithomoo/PHISHGUARD)
