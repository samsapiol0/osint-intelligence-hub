# Obsidian OSINT Intelligence Hub

A privacy-first, cloud-ready starter implementation for responsible public-source research.

## Included
- Dark responsive investigation console
- Domain DNS and TLS certificate metadata checks
- Email syntax/domain checks (no mailbox probing or breach lookup)
- Phone number format checks (no subscriber lookup or location tracking)
- Username input validation for self-audit workflows (no automated account enumeration)
- Public-web module interface with explicit provider-not-configured state
- JSON session report export
- Docker deployment support

## Not included
This project does not search private individuals, scrape data brokers, query stolen/leaked databases, retrieve passwords, identify private phone subscribers, or bypass access controls. It does not claim to find "everything" about a person.

## Run locally
Python 3.10+ recommended.

```bash
python -m venv .venv
# Windows PowerShell:
.venv\\Scripts\\Activate.ps1
# macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000

## Run with Docker
```bash
docker build -t obsidian-osint .
docker run --rm -p 5000:5000 obsidian-osint
```

## Production notes
- Put the app behind HTTPS and a production WSGI server (e.g. Gunicorn).
- Add authentication, authorization, CSRF protection, audit logging, and rate limits before exposing it publicly.
- Keep API keys server-side and use a licensed search provider for public-web research.
- Add retention controls and a clear lawful-use policy.
- DNS/TLS results are point-in-time observations and may vary by network.
- This starter has not been penetration-tested or independently security-audited.
