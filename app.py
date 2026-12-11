import ipaddress
import os
import re
import sqlite3
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from flask import Flask, flash, redirect, render_template, request, url_for

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-development-key")
DATABASE = os.environ.get("DATABASE_PATH", "cyberlab.db")

SECURITY_HEADERS = {
    "Content-Security-Policy": "Helps control which sources a browser may load.",
    "Strict-Transport-Security": "Tells browsers to use HTTPS for future visits.",
    "X-Content-Type-Options": "Helps prevent MIME-type sniffing.",
    "X-Frame-Options": "Helps reduce clickjacking risk.",
    "Referrer-Policy": "Controls how much referrer information browsers send.",
    "Permissions-Policy": "Controls access to browser features such as camera and microphone.",
}


def db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with db() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                label TEXT NOT NULL,
                device_type TEXT NOT NULL,
                notes TEXT DEFAULT '',
                created_at TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                grade TEXT NOT NULL,
                missing_headers TEXT NOT NULL,
                checked_at TEXT NOT NULL
            )
        """)


def validate_public_http_url(value):
    parsed = urlparse(value.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a complete http:// or https:// website address.")
    if parsed.username or parsed.password:
        raise ValueError("Website addresses must not contain embedded credentials.")
    host = parsed.hostname.lower()
    if host in ("localhost",) or host.endswith(".localhost") or host.endswith(".local"):
        raise ValueError("This checker only accepts public website hostnames.")
    try:
        address = ipaddress.ip_address(host)
        if not address.is_global:
            raise ValueError("Private, local, and reserved IP addresses are not allowed.")
    except ValueError as error:
        if "not allowed" in str(error):
            raise
        if re.fullmatch(r"[0-9.]+", host):
            raise ValueError("Enter a valid public hostname.")
    return value.strip()


@app.route("/")
def index():
    with db() as connection:
        devices = connection.execute("SELECT * FROM devices ORDER BY id DESC").fetchall()
        checks = connection.execute("SELECT * FROM checks ORDER BY id DESC LIMIT 5").fetchall()
    return render_template("index.html", devices=devices, checks=checks,
                           header_count=len(SECURITY_HEADERS))


@app.post("/devices")
def add_device():
    label = request.form.get("label", "").strip()
    device_type = request.form.get("device_type", "").strip()
    notes = request.form.get("notes", "").strip()
    allowed_types = {"Phone", "Computer", "Tablet", "Router", "Other"}
    if not label or device_type not in allowed_types:
        flash("Enter a device name and choose a valid device type.", "error")
        return redirect(url_for("index"))
    with db() as connection:
        connection.execute(
            "INSERT INTO devices (label, device_type, notes, created_at) VALUES (?, ?, ?, ?)",
            (label[:80], device_type, notes[:240],
             datetime.now(timezone.utc).isoformat(timespec="seconds"))
        )
    flash("Your device was added to the private inventory.", "success")
    return redirect(url_for("index"))


@app.post("/devices/<int:device_id>/delete")
def delete_device(device_id):
    with db() as connection:
        connection.execute("DELETE FROM devices WHERE id = ?", (device_id,))
    flash("Device removed from inventory.", "success")
    return redirect(url_for("index"))


@app.post("/check-headers")
def check_headers():
    target = request.form.get("target", "").strip()
    authorized = request.form.get("authorized")
    if authorized != "yes":
        flash("Confirm that you own the website or have permission to test it.", "error")
        return redirect(url_for("index"))
    try:
        target = validate_public_http_url(target)
        response = requests.get(
            target,
            timeout=8,
            allow_redirects=True,
            headers={"User-Agent": "CybersecurityLab/1.0 (basic security-header check)"}
        )
        present = [name for name in SECURITY_HEADERS if name in response.headers]
        missing = [name for name in SECURITY_HEADERS if name not in response.headers]
        score = round((len(present) / len(SECURITY_HEADERS)) * 100)
        grade = "Good" if score >= 80 else "Needs improvement" if score >= 50 else "Review"
        with db() as connection:
            connection.execute(
                "INSERT INTO checks (target, grade, missing_headers, checked_at) VALUES (?, ?, ?, ?)",
                (target, f"{grade} ({score}%)", ", ".join(missing),
                 datetime.now(timezone.utc).isoformat(timespec="seconds"))
            )
        return render_template("result.html", target=target, response=response,
                               present=present, missing=missing,
                               descriptions=SECURITY_HEADERS, score=score, grade=grade)
    except (ValueError, requests.RequestException) as error:
        flash(f"Check could not be completed: {error}", "error")
        return redirect(url_for("index"))


@app.errorhandler(404)
def not_found(_error):
    return render_template("404.html"), 404


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
