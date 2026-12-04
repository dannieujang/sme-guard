import csv
from functools import wraps
import io
import os
from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from dotenv import load_dotenv
from flask import Flask, render_template, request, redirect, url_for, session, Response
from core.database import init_db, get_dashboard_stats, get_recent_attacks

# Load variables directly from the root .env file
load_dotenv(ROOT_DIR / ".env")

app = Flask(__name__)

# Require credentials to be set in .env (fails fast if .env is missing or incomplete)
try:
    app.secret_key = os.environ["SME_GUARD_SECRET"]
    ADMIN_USER = os.environ["SME_GUARD_USER"]
    ADMIN_PASS = os.environ["SME_GUARD_PASS"]
except KeyError as missing_key:
    raise RuntimeError(
        f"Missing required environment variable: {missing_key}. "
        f"Copy .env.example to .env in {ROOT_DIR} and fill in your credentials."
    ) from None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("authenticated"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        if request.form.get("username") == ADMIN_USER and request.form.get("password") == ADMIN_PASS:
            session["authenticated"] = True
            return redirect(url_for("index"))
        error = "Invalid username or password."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    severity = request.args.get("severity", "ALL")
    search = request.args.get("search", "").strip()
    stats = get_dashboard_stats()
    attacks = get_recent_attacks(severity=severity, search=search)
    return render_template("index.html", stats=stats, attacks=attacks, severity=severity, search=search)


@app.route("/export.csv")
@login_required
def export_csv():
    attacks = get_recent_attacks(limit=5000)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "ID", "Timestamp (UTC)", "Severity", "Category", "Source IP",
        "Country", "ISP", "Method", "Path", "Query", "User-Agent", "Payload", "Summary"
    ])
    for a in attacks:
        writer.writerow([
            a["id"], a["timestamp"], a["severity"], a["category"], a["source_ip"],
            a["country"], a["isp"], a["method"], a["path"], a["query_string"],
            a["user_agent"], a["payload"], a["summary"]
        ])
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=sme_guard_report.csv"},
    )


if __name__ == "__main__":
    init_db()
    print("[*] SME Guard Dashboard active on http://127.0.0.1:5000")
    app.run(host="0.0.0.0", port=5000)