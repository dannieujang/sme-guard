from datetime import datetime, timezone
from pathlib import Path
import sys

# Ensure the root project folder is in Python's path so we can import `core`
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from flask import Flask, request, make_response
from core.classifier import classify_request
from core.database import init_db, log_attack
from core.geoip import lookup_ip

app = Flask(__name__)

# Realistic fake WordPress login HTML to entice brute-force bots
FAKE_WP_LOGIN = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Log In &lsaquo; Acme Solutions &mdash; WordPress</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f0f0f1; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .login-box { background: #fff; padding: 26px 24px; border: 1px solid #c3c4c7; width: 320px; box-shadow: 0 1px 3px rgba(0,0,0,.04); }
        h1 { text-align: center; font-size: 20px; color: #3c434a; margin-bottom: 20px; }
        label { display: block; font-size: 14px; margin-bottom: 4px; color: #3c434a; }
        input[type="text"], input[type="password"] { width: 100%; padding: 8px; margin-bottom: 16px; border: 1px solid #8c8f94; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; background: #2271b1; color: #fff; border: none; padding: 10px; border-radius: 4px; font-size: 14px; cursor: pointer; }
        .error { border-left: 4px solid #d63638; padding: 10px; margin-bottom: 16px; background: #fff; box-shadow: 0 1px 1px rgba(0,0,0,.04); font-size: 13px; }
    </style>
</head>
<body>
    <div class="login-box">
        <h1>WordPress</h1>
        {error_block}
        <form method="POST" action="/wp-login.php">
            <label for="user_login">Username or Email Address</label>
            <input type="text" name="log" id="user_login" required>
            <label for="user_pass">Password</label>
            <input type="password" name="pwd" id="user_pass" required>
            <button type="submit">Log In</button>
        </form>
    </div>
</body>
</html>"""


def get_client_ip() -> str:
    """Extract real attacker IP even behind a reverse proxy or Docker bridge."""
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "0.0.0.0"


def capture_event() -> None:
    """Classify and record every incoming HTTP request."""
    source_ip = get_client_ip()
    method = request.method
    path = request.path
    query_string = request.query_string.decode("utf-8", errors="replace")
    user_agent = request.headers.get("User-Agent", "")

    # Capture both form data and raw body payloads (up to 2 KB to prevent memory abuse)
    if request.form:
        payload = "&".join(f"{k}={v}" for k, v in request.form.items())[:2048]
    else:
        payload = request.get_data(as_text=True)[:2048]

    classification = classify_request(
        method=method,
        path=path,
        query_string=query_string,
        payload=payload,
        user_agent=user_agent,
    )
    country, isp = lookup_ip(source_ip)

    log_attack({
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": source_ip,
        "country": country,
        "isp": isp,
        "method": method,
        "path": path,
        "query_string": query_string,
        "user_agent": user_agent,
        "payload": payload,
        "category": classification["category"],
        "severity": classification["severity"],
        "summary": classification["summary"],
    })


@app.route("/wp-login.php", methods=["GET", "POST"])
def wp_login():
    capture_event()
    error_html = ""
    if request.method == "POST":
        error_html = '<div class="error"><strong>Error:</strong> The username or password you entered is incorrect.</div>'
    resp = make_response(FAKE_WP_LOGIN.replace("{error_block}", error_html), 200)
    resp.headers["X-Powered-By"] = "PHP/8.1.2"
    return resp


@app.route("/", defaults={"subpath": ""}, methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"])
@app.route("/<path:subpath>", methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"])
def catch_all(subpath: str):
    capture_event()
    # Pretend to be an Apache/WordPress server so scanners keep probing
    body = """<!DOCTYPE html><html><head><title>Acme Solutions - Corporate Portal</title>
    <meta name="generator" content="WordPress 6.4.2" /></head>
    <body><h1>Welcome to Acme Solutions</h1><p>Site under scheduled maintenance.</p></body></html>"""
    status = 200 if subpath == "" else 404
    resp = make_response(body, status)
    resp.headers["Server"] = "Apache/2.4.58 (Ubuntu)"
    resp.headers["X-Powered-By"] = "PHP/8.1.2"
    return resp


if __name__ == "__main__":
    init_db()
    print("[*] SME Guard Honeypot active on http://0.0.0.0:8080")
    app.run(host="0.0.0.0", port=8080)