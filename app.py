from flask import Flask, render_template, request, jsonify, send_file
from urllib.parse import urlparse
import socket, ssl, json, re, io, os
from datetime import datetime, timezone

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024

# This MVP deliberately avoids people-search, data-broker scraping, breached-data
# lookups, credential collection, and identification of private individuals.

def valid_domain(value):
    value = value.strip().lower()
    if value.startswith(("http://", "https://")):
        value = urlparse(value).hostname or ""
    if len(value) > 253 or "." not in value:
        return None
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}", value):
        return None
    return value

@app.get("/")
def home():
    return render_template("index.html")

@app.post("/api/analyze")
def analyze():
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "")
    value = str(data.get("value", "")).strip()
    if not value or len(value) > 253:
        return jsonify(error="Enter a valid value (maximum 253 characters)."), 400

    result = {"mode": mode, "input": value, "checked_at": datetime.now(timezone.utc).isoformat(),
              "scope": "Public, non-sensitive metadata only"}
    if mode == "domain":
        domain = valid_domain(value)
        if not domain:
            return jsonify(error="Enter a valid domain name."), 400
        result["input"] = domain
        result["dns"] = {}
        for record, kind in (("A", socket.SOCK_STREAM),):
            try:
                result["dns"][record] = sorted({x[4][0] for x in socket.getaddrinfo(domain, None, type=kind)})
            except Exception:
                result["dns"][record] = []
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=3) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as secure:
                    cert = secure.getpeercert()
                    result["tls"] = {
                        "subject": dict(x[0] for x in cert.get("subject", [])),
                        "issuer": dict(x[0] for x in cert.get("issuer", [])),
                        "not_after": cert.get("notAfter")
                    }
        except Exception as exc:
            result["tls"] = {"status": "Could not retrieve certificate", "detail": str(exc)[:160]}
        result["notes"] = ["DNS and TLS observations are point-in-time and do not establish ownership or trust."]
    elif mode == "email":
        if not re.fullmatch(r"[^\\s@]+@[^\\s@]+\\.[^\\s@]+", value):
            return jsonify(error="Enter a syntactically valid email address."), 400
        domain = valid_domain(value.rsplit("@", 1)[1])
        result["domain"] = domain
        result["checks"] = {
            "syntax": "Valid format",
            "domain": "Valid domain syntax" if domain else "Invalid domain syntax",
            "privacy": "No mailbox probing, identity lookup, or breached-credential search is performed."
        }
        if domain:
            try:
                import socket as _socket
                result["mx_hint"] = "Domain resolves" if _socket.getaddrinfo(domain, None) else "No DNS result"
            except Exception:
                result["mx_hint"] = "Domain did not resolve from this server"
    elif mode == "phone":
        # Parse only; do not reverse-lookup subscriber identity.
        digits = re.sub(r"\\D", "", value)
        if len(digits) < 7 or len(digits) > 15:
            return jsonify(error="Enter a phone number with 7–15 digits; include country code where possible."), 400
        result["normalized_digits"] = digits
        result["checks"] = {
            "length": "Within international numbering length bounds",
            "subscriber_identity": "Not queried",
            "location": "No precise location or subscriber identity is inferred"
        }
    elif mode == "username":
        if not re.fullmatch(r"[A-Za-z0-9._-]{2,30}", value):
            return jsonify(error="Use 2–30 letters, numbers, dots, underscores, or hyphens."), 400
        result["checks"] = {
            "input": "Valid username format",
            "account_enumeration": "Automated cross-site account enumeration is disabled.",
            "next_step": "For an account you own or are authorized to audit, review its platform privacy and security settings."
        }
    elif mode == "public_web":
        result["checks"] = {
            "status": "Search provider not configured",
            "setup": "Configure a compliant search API before enabling public-web queries.",
            "safe_use": "Use public professional, organizational, and self-audit sources. Do not target private individuals."
        }
    else:
        return jsonify(error="Unsupported analysis module."), 400

    return jsonify(result)

@app.post("/api/report")
def report():
    payload = request.get_json(silent=True) or {}
    # Report contains only the results the user already sees in this session.
    report_data = {
        "title": "OSINT Intelligence Hub — Session Report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "notice": "Public/non-sensitive metadata only. Verify findings independently.",
        "results": payload.get("results", [])
    }
    raw = json.dumps(report_data, indent=2).encode("utf-8")
    return send_file(io.BytesIO(raw), mimetype="application/json",
                     as_attachment=True, download_name="osint-session-report.json")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
