import ipaddress
from html.parser import HTMLParser
import os
import re
import socket
import sqlite3
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse, urldefrag

import requests
from flask import Flask, flash, redirect, render_template, request, url_for

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-development-key")
DATABASE = os.environ.get("DATABASE_PATH", "cyberlab.db")

HEADER_INFO = {
    "Content-Security-Policy": "Controls which sources a browser may load. Review the policy for unsafe or overly broad rules.",
    "Strict-Transport-Security": "Tells browsers to use HTTPS on future visits. It is meaningful only when served over HTTPS.",
    "X-Content-Type-Options": "The recommended value is nosniff.",
    "X-Frame-Options": "Common safe values are DENY or SAMEORIGIN. CSP frame-ancestors is a modern alternative.",
    "Referrer-Policy": "Controls how much referrer information browsers send.",
    "Permissions-Policy": "Controls access to browser features such as camera and microphone.",
}

VALID_REFERRER_POLICIES = {
    "no-referrer", "no-referrer-when-downgrade", "origin",
    "origin-when-cross-origin", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin", "unsafe-url",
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
    value = value.strip()
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a complete http:// or https:// website address.")
    if parsed.username or parsed.password:
        raise ValueError("Website addresses must not contain embedded credentials.")

    host = parsed.hostname.lower()
    if host == "localhost" or host.endswith((".localhost", ".local")):
        raise ValueError("Local website addresses are not allowed.")

    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        if re.fullmatch(r"[0-9.]+", host):
            raise ValueError("Enter a valid public hostname.")
        try:
            addresses = list({
                ipaddress.ip_address(item[4][0])
                for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            })
        except socket.gaierror:
            raise ValueError("The website hostname could not be resolved.")

    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError("The website must resolve only to public IP addresses.")
    return value


def review_headers(headers, scheme):
    findings = []
    for name, description in HEADER_INFO.items():
        value = headers.get(name, "").strip()
        status = "Review"
        explanation = description

        if not value:
            if name == "Strict-Transport-Security" and scheme != "https":
                status = "Not assessed"
                explanation = "This response used HTTP. Check the HTTPS version of the website for HSTS."
            elif name == "X-Frame-Options" and headers.get("Content-Security-Policy", "").lower().find("frame-ancestors") >= 0:
                status = "Alternative found"
                explanation = "X-Frame-Options is absent, but the Content-Security-Policy includes frame-ancestors."
            else:
                status = "Missing"
                explanation = description + " No value was returned in this response."
        elif name == "Content-Security-Policy":
            lowered = value.lower()
            if "unsafe-inline" in lowered or "unsafe-eval" in lowered or "*" in lowered:
                status = "Review configuration"
                explanation = "The policy contains unsafe-inline, unsafe-eval, or a wildcard. These can weaken restrictions; check whether they are necessary."
            else:
                status = "Present"
                explanation = "A policy was returned. This basic check does not validate every directive or source."
        elif name == "Strict-Transport-Security":
            match = re.search(r"max-age\s*=\s*(\d+)", value, re.I)
            if scheme != "https":
                status = "Review"
                explanation = "HSTS was returned over HTTP. Browsers rely on HSTS delivered securely over HTTPS."
            elif not match or int(match.group(1)) == 0:
                status = "Review configuration"
                explanation = "A positive max-age is normally needed for HSTS to take effect."
            else:
                status = "Present"
                explanation = "A positive max-age was found. This check does not assess the full deployment."
        elif name == "X-Content-Type-Options":
            if value.lower() == "nosniff":
                status = "Present"
            else:
                status = "Review configuration"
                explanation = "The value is not nosniff, which is the commonly recommended setting."
        elif name == "X-Frame-Options":
            if value.upper() in ("DENY", "SAMEORIGIN"):
                status = "Present"
            else:
                status = "Review configuration"
                explanation = "The value is not DENY or SAMEORIGIN. Check whether CSP frame-ancestors is configured."
        elif name == "Referrer-Policy":
            policies = [part.strip().lower() for part in value.split(",")]
            if any(policy in VALID_REFERRER_POLICIES for policy in policies):
                status = "Present"
            else:
                status = "Review configuration"
                explanation = "The value does not match a commonly recognized Referrer-Policy token."
        elif name == "Permissions-Policy":
            if value:
                status = "Present"
                explanation = "A policy was returned. This check does not verify whether each directive is appropriately restricted."

        findings.append({
            "name": name,
            "value": value or "Not returned",
            "status": status,
            "explanation": explanation,
        })
    return findings


@app.route("/")
def index():
    with db() as connection:
        devices = connection.execute("SELECT * FROM devices ORDER BY id DESC").fetchall()
        checks = connection.execute("SELECT * FROM checks ORDER BY id DESC LIMIT 5").fetchall()
    return render_template("index.html", devices=devices, checks=checks,
                           header_count=len(HEADER_INFO))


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
            timeout=(4, 8),
            allow_redirects=False,
            headers={"User-Agent": "CybersecurityLab/1.1 (basic security-header review)"}
        )
        parsed_target = urlparse(target)
        findings = review_headers(response.headers, parsed_target.scheme)
        review_count = sum(
            item["status"] in ("Missing", "Review", "Review configuration")
            for item in findings
        )
        if review_count == 0:
            assessment = "No issues flagged in this limited header review"
        elif review_count <= 2:
            assessment = "Some header settings need review"
        else:
            assessment = "Several header settings need review"

        present_count = sum(item["status"] in ("Present", "Alternative found") for item in findings)
        review_summary = f"{present_count} present or alternative · {review_count} to review"
        missing_summary = ", ".join(
            item["name"] for item in findings
            if item["status"] in ("Missing", "Review", "Review configuration")
        ) or "No findings flagged"
        with db() as connection:
            connection.execute(
                "INSERT INTO checks (target, grade, missing_headers, checked_at) VALUES (?, ?, ?, ?)",
                (target, review_summary + " (not a security score)", missing_summary,
                 datetime.now(timezone.utc).isoformat(timespec="seconds"))
            )

        redirect_location = response.headers.get("Location")
        return render_template(
            "result.html",
            target=target,
            final_url=response.url,
            response=response,
            findings=findings,
            assessment=assessment,
            review_count=review_count,
            redirect_location=redirect_location,
        )
    except (ValueError, requests.RequestException) as error:
        flash(f"Check could not be completed: {error}", "error")
        return redirect(url_for("index"))


CODE_RULES = {
    "python": [
        (r"\beval\s*\(", "High", "Use safer parsing or explicit logic instead of evaluating text as Python.", "Dynamic code evaluation"),
        (r"\bexec\s*\(", "High", "Avoid executing dynamically supplied code. Use explicit, limited operations.", "Dynamic code execution"),
        (r"\bshell\s*=\s*True", "High", "Avoid shell=True with values influenced by users. Prefer argument lists and validated inputs.", "Shell command execution"),
        (r"\bdebug\s*=\s*True", "Medium", "Disable Flask debug mode outside local development.", "Debug mode enabled"),
        (r"\b(cursor|connection)\.execute\s*\(\s*f[\"']", "High", "Use parameterized SQL placeholders instead of building SQL with f-strings.", "Possible SQL query interpolation"),
    ],
    "javascript": [
        (r"\beval\s*\(", "High", "Avoid eval(). Parse data as JSON and call known functions explicitly.", "Dynamic code evaluation"),
        (r"\.innerHTML\s*=", "Medium", "If content can include user input, use textContent or sanitize it with a trusted sanitizer.", "HTML injection risk"),
        (r"\bdocument\.write\s*\(", "Medium", "Prefer safe DOM methods such as createElement() and textContent.", "Unsafe document writing"),
        (r"\bnew\s+Function\s*\(", "High", "Avoid constructing executable code from strings.", "Dynamic function construction"),
    ],
    "html": [
        (r"\bon(?:click|load|error|mouseover)\s*=", "Medium", "Move event handling into reviewed JavaScript files and avoid inline handlers where possible.", "Inline event handler"),
        (r"<script\b[^>]*\bsrc\s*=\s*[\"']http://", "Medium", "Load scripts over HTTPS and verify that third-party scripts are trusted.", "Non-HTTPS script source"),
        (r"<form\b[^>]*\bmethod\s*=\s*[\"']get[\"'][^>]*>[\s\S]{0,1200}<input\b[^>]*type\s*=\s*[\"']password", "Medium", "Do not submit passwords in URL query strings. Use POST over HTTPS.", "Password field in a GET form"),
    ],
}


def analyze_source_code(source, language):
    findings = []
    lines = source.splitlines()
    for line_number, line in enumerate(lines, start=1):
        for pattern, severity, recommendation, title in CODE_RULES[language]:
            if re.search(pattern, line, re.I):
                findings.append({
                    "line": line_number,
                    "severity": severity,
                    "title": title,
                    "snippet": line.strip()[:220],
                    "recommendation": recommendation,
                })

        secret_pattern = (
            r"(?i)(?:api[_-]?key|secret[_-]?key|password|passwd|token)"
            r"\s*[:=]\s*[\"'][^\"']{8,}[\"']"
        )
        if re.search(secret_pattern, line):
            findings.append({
                "line": line_number,
                "severity": "High",
                "title": "Possible hard-coded secret",
                "snippet": line.strip()[:220],
                "recommendation": "Remove credentials from source code. Load secrets from environment variables or a secret manager, and rotate any real secret that was exposed.",
            })

    return findings


@app.post("/check-code")
def check_code():
    source = request.form.get("source_code", "")
    language = request.form.get("language", "").lower()
    allowed_languages = {"python", "javascript", "html"}
    if language not in allowed_languages:
        flash("Choose Python, JavaScript, or HTML.", "error")
        return redirect(url_for("index"))
    if not source.strip():
        flash("Paste some source code before starting the review.", "error")
        return redirect(url_for("index"))
    if len(source) > 20000:
        flash("Please keep the code sample below 20,000 characters.", "error")
        return redirect(url_for("index"))

    findings = analyze_source_code(source, language)
    counts = {
        "High": sum(item["severity"] == "High" for item in findings),
        "Medium": sum(item["severity"] == "Medium" for item in findings),
    }
    return render_template(
        "code_result.html",
        language=language.title(),
        findings=findings,
        counts=counts,
        lines=len(source.splitlines()),
    )


def scan_website_response(response, requested_url):
    parsed = urlparse(requested_url)
    findings = []

    def add(title, severity, status, details):
        findings.append({
            "title": title,
            "severity": severity,
            "status": status,
            "details": details,
        })

    if parsed.scheme == "https":
        add("HTTPS connection", "Info", "Passed",
            "The connection used HTTPS and the TLS certificate was verified by the HTTP client.")
    else:
        add("HTTPS connection", "High", "Needs attention",
            "The submitted URL uses HTTP, so this request was not protected by HTTPS.")

    headers = response.headers
    if parsed.scheme == "https" and headers.get("Strict-Transport-Security"):
        hsts = headers.get("Strict-Transport-Security", "")
        max_age = re.search(r"max-age\\s*=\\s*(\\d+)", hsts, re.I)
        if max_age and int(max_age.group(1)) > 0:
            add("HTTP Strict Transport Security", "Info", "Passed",
                "A positive HSTS max-age was returned. Other HSTS directives were not fully assessed.")
        else:
            add("HTTP Strict Transport Security", "Medium", "Review",
                "The HSTS header is present but a positive max-age was not confirmed.")
    elif parsed.scheme == "https":
        add("HTTP Strict Transport Security", "Medium", "Review",
            "No HSTS header was returned in this response.")

    csp = headers.get("Content-Security-Policy", "")
    if not csp:
        add("Content Security Policy", "Medium", "Review",
            "No Content-Security-Policy header was returned. Some sites may enforce policy another way.")
    elif "unsafe-eval" in csp.lower() or "unsafe-inline" in csp.lower() or "*" in csp:
        add("Content Security Policy", "Medium", "Review",
            "The policy contains potentially broad or unsafe directives. Review the full policy and site requirements.")
    else:
        add("Content Security Policy", "Info", "Present",
            "A Content-Security-Policy header was returned; this quick check does not validate all directives.")

    if headers.get("X-Content-Type-Options", "").lower() != "nosniff":
        add("MIME type protection", "Low", "Review",
            "X-Content-Type-Options: nosniff was not found.")
    else:
        add("MIME type protection", "Info", "Passed",
            "The recommended nosniff value was returned.")

    if not headers.get("X-Frame-Options") and "frame-ancestors" not in csp.lower():
        add("Clickjacking protection", "Low", "Review",
            "Neither X-Frame-Options nor a CSP frame-ancestors directive was detected.")
    else:
        add("Clickjacking protection", "Info", "Present",
            "A common framing restriction was detected.")

    set_cookie_values = []
    raw_headers = getattr(getattr(response, "raw", None), "headers", None)
    if raw_headers and hasattr(raw_headers, "getlist"):
        set_cookie_values = raw_headers.getlist("Set-Cookie")
    if not set_cookie_values and headers.get("Set-Cookie"):
        set_cookie_values = [headers.get("Set-Cookie")]

    if not set_cookie_values:
        add("Cookie flags", "Info", "Not observed",
            "No Set-Cookie header was returned in this response, so cookie flags could not be assessed.")
    else:
        cookie_issues = []
        for cookie in set_cookie_values:
            lower_cookie = cookie.lower()
            if parsed.scheme == "https" and "; secure" not in lower_cookie and not lower_cookie.endswith("; secure"):
                cookie_issues.append("Secure flag absent")
            if "; httponly" not in lower_cookie:
                cookie_issues.append("HttpOnly flag absent")
            if "samesite=" not in lower_cookie:
                cookie_issues.append("SameSite attribute absent")
        if cookie_issues:
            add("Cookie flags", "Medium", "Review",
                "One or more cookies may be missing recommended flags: " + "; ".join(sorted(set(cookie_issues))) + ". Check each cookie individually.")
        else:
            add("Cookie flags", "Info", "Passed",
                "The returned cookies included the checked security attributes.")

    server_header = headers.get("Server")
    powered_by = headers.get("X-Powered-By")
    if server_header or powered_by:
        exposed = []
        if server_header:
            exposed.append("Server: " + server_header[:120])
        if powered_by:
            exposed.append("X-Powered-By: " + powered_by[:120])
        add("Server information disclosure", "Low", "Information exposed",
            "The response reveals technology information: " + "; ".join(exposed) + ". This is not proof of a vulnerability.")
    else:
        add("Server information disclosure", "Info", "No obvious banner",
            "No Server or X-Powered-By value was visible in the response.")

    cors = headers.get("Access-Control-Allow-Origin", "")
    credentials = headers.get("Access-Control-Allow-Credentials", "").lower()
    if cors == "*" and credentials == "true":
        add("CORS configuration", "High", "Review urgently",
            "The response combines wildcard Access-Control-Allow-Origin with credentials. Verify the actual CORS behavior and correct the policy.")
    elif cors == "*":
        add("CORS configuration", "Low", "Review",
            "A wildcard CORS origin is configured. Confirm that public cross-origin access is intentional.")
    else:
        add("CORS configuration", "Info", "No wildcard detected",
            "No wildcard Access-Control-Allow-Origin value was detected in this response.")

    if response.is_redirect:
        add("Redirect handling", "Info", "Redirect returned",
            "The server returned a redirect. CyberLab did not follow it; scan the destination separately if authorized.")

    return findings


@app.post("/scan-website")
def scan_website():
    target = request.form.get("scan_target", "").strip()
    authorized = request.form.get("scan_authorized")
    if authorized != "yes":
        flash("Confirm that you own the website or have permission to scan it.", "error")
        return redirect(url_for("index"))

    try:
        target = validate_public_http_url(target)
        response = requests.get(
            target,
            timeout=(4, 8),
            allow_redirects=False,
            stream=True,
            headers={"User-Agent": "CybersecurityLab/1.2 (authorized passive security review)"},
        )
        try:
            findings = scan_website_response(response, target)
            status_code = response.status_code
            reason = response.reason
            final_url = response.url
            redirect_location = response.headers.get("Location")
        finally:
            response.close()

        high_count = sum(item["severity"] == "High" for item in findings)
        medium_count = sum(item["severity"] == "Medium" for item in findings)
        low_count = sum(item["severity"] == "Low" for item in findings)
        return render_template(
            "scan_result.html",
            target=target,
            final_url=final_url,
            status_code=status_code,
            reason=reason,
            redirect_location=redirect_location,
            findings=findings,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
        )
    except (ValueError, requests.RequestException) as error:
        flash(f"Website scan could not be completed: {error}", "error")
        return redirect(url_for("index"))


class PageLinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.resources = []
        self.forms_without_method = 0
        self._in_form = False

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "a" and values.get("href"):
            self.links.append(values["href"].strip())
        if tag in ("script", "img", "link", "source") and values.get("src"):
            self.resources.append(values["src"].strip())
        if tag == "link" and values.get("href"):
            self.resources.append(values["href"].strip())
        if tag == "form" and not values.get("method"):
            self.forms_without_method += 1


def read_small_response(url):
    response = requests.get(
        url,
        timeout=(4, 6),
        allow_redirects=False,
        stream=True,
        headers={"User-Agent": "CybersecurityLab/1.3 (authorized site health review)"},
    )
    chunks = []
    total = 0
    try:
        for chunk in response.iter_content(chunk_size=8192):
            if not chunk:
                continue
            total += len(chunk)
            if total > 750000:
                break
            chunks.append(chunk)
        body = b"".join(chunks)
        encoding = response.encoding or "utf-8"
        return response.status_code, response.headers, body.decode(encoding, errors="replace"), response.headers.get("Content-Type", "")
    finally:
        response.close()


def find_site_bugs(start_url):
    base = urlparse(start_url)
    origin_host = (base.hostname or "").lower()
    origin_port = base.port
    findings = []
    checked_pages = set()
    pending_pages = [start_url]
    checked_urls = set()
    discovered_links = []
    discovered_link_urls = set()
    broken_count = 0
    checked_links = 0
    checked_resources = 0

    def add(kind, url, status, detail, fix):
        findings.append({
            "kind": kind,
            "url": url,
            "status": status,
            "detail": detail,
            "fix": fix,
        })

    while pending_pages and len(checked_pages) < 6 and len(checked_urls) < 24:
        page_url = pending_pages.pop(0)
        page_url, _fragment = urldefrag(page_url)
        if page_url in checked_pages:
            continue
        parsed_page = urlparse(page_url)
        if parsed_page.scheme not in ("http", "https") or parsed_page.hostname != origin_host or parsed_page.port != origin_port:
            continue
        try:
            validate_public_http_url(page_url)
            status, headers, html, content_type = read_small_response(page_url)
        except (ValueError, requests.RequestException) as error:
            add("Page request", page_url, "Could not check", str(error), "Check the URL, DNS, hosting service and network connection.")
            checked_pages.add(page_url)
            continue

        checked_pages.add(page_url)
        checked_urls.add(page_url)
        if status >= 400:
            broken_count += 1
            add("Page response", page_url, str(status), "This page returned an HTTP error status.", "Check the route, page file, server logs and any rewrite rules.")
            continue
        if 300 <= status < 400:
            add("Redirect", page_url, str(status), "The page redirects. CyberLab did not follow redirects.", "Confirm the redirect destination and update internal links to the intended canonical URL.")
            continue
        if "text/html" not in content_type.lower():
            continue

        parser = PageLinkParser()
        try:
            parser.feed(html)
        except Exception:
            add("HTML parsing", page_url, "Could not fully parse", "The page contains markup that the simple parser could not fully read.", "Validate the page with an HTML validator and inspect browser developer tools.")
            continue

        if parser.forms_without_method:
            add("Form method", page_url, "Review", f"{parser.forms_without_method} form(s) do not specify a method.", "Set an explicit method such as GET for searches or POST for changes; ensure sensitive forms use HTTPS.")

        for raw_link in parser.links:
            if len(checked_urls) >= 24:
                break
            if not raw_link or raw_link.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
                continue
            absolute = urldefrag(urljoin(page_url, raw_link))[0]
            parsed = urlparse(absolute)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                continue

            if absolute not in discovered_link_urls and len(discovered_links) < 100:
                discovered_link_urls.add(absolute)
                is_internal = parsed.hostname.lower() == origin_host and parsed.port == origin_port
                discovered_links.append({
                    "url": absolute,
                    "type": "Internal" if is_internal else "External",
                    "source_page": page_url,
                })

            if parsed.hostname.lower() != origin_host or parsed.port != origin_port:
                continue
            if absolute not in checked_urls and absolute not in pending_pages and len(checked_pages) < 6:
                pending_pages.append(absolute)
            if absolute in checked_urls:
                continue
            try:
                validate_public_http_url(absolute)
                link_status, _h, _body, _ct = read_small_response(absolute)
                checked_urls.add(absolute)
                checked_links += 1
                if link_status >= 400:
                    broken_count += 1
                    add("Internal link", absolute, str(link_status), "An internal link returned an HTTP error.", "Correct the href, restore the missing page, or add an appropriate redirect.")
                elif 300 <= link_status < 400:
                    add("Internal link", absolute, str(link_status), "This internal link redirects.", "Update the link to point directly to the intended destination where appropriate.")
            except (ValueError, requests.RequestException) as error:
                checked_urls.add(absolute)
                add("Internal link", absolute, "Could not check", str(error), "Check whether the route exists and whether the server is reachable.")

        for raw_resource in parser.resources:
            if len(checked_urls) >= 24:
                break
            if not raw_resource or raw_resource.startswith(("data:", "javascript:")):
                continue
            resource_url = urldefrag(urljoin(page_url, raw_resource))[0]
            parsed = urlparse(resource_url)
            if parsed.scheme not in ("http", "https") or parsed.hostname != origin_host or parsed.port != origin_port or resource_url in checked_urls:
                continue
            try:
                validate_public_http_url(resource_url)
                resource_status, _h, _body, _ct = read_small_response(resource_url)
                checked_urls.add(resource_url)
                checked_resources += 1
                if resource_status >= 400:
                    add("Page resource", resource_url, str(resource_status), "An image, script, stylesheet or other same-site resource returned an HTTP error.", "Check the file path, filename capitalization, deployment folder and static-file configuration.")
            except (ValueError, requests.RequestException) as error:
                checked_urls.add(resource_url)
                add("Page resource", resource_url, "Could not check", str(error), "Check that the resource exists and is reachable from the website.")

    if not findings:
        add("Basic page and link checks", start_url, "No issue detected", "No broken same-site links or obvious page errors were found within the limited pages checked.", "Review the website manually and test its interactive features in a browser.")
    return {
        "findings": findings,
        "pages_checked": len(checked_pages),
        "urls_checked": len(checked_urls),
        "broken_count": broken_count,
        "links_checked": checked_links,
        "resources_checked": checked_resources,
        "discovered_links": discovered_links,
        "links_truncated": len(discovered_links) >= 100,
        "truncated": bool(pending_pages) or len(checked_urls) >= 24,
    }


@app.post("/find-bugs")
def find_bugs():
    target = request.form.get("bug_target", "").strip()
    if request.form.get("bug_authorized") != "yes":
        flash("Confirm that you own the website or have permission to check it.", "error")
        return redirect(url_for("index"))
    try:
        target = validate_public_http_url(target)
        report = find_site_bugs(target)
        return render_template("bug_result.html", target=target, **report)
    except (ValueError, requests.RequestException) as error:
        flash(f"Bug check could not be completed: {error}", "error")
        return redirect(url_for("index"))


@app.errorhandler(404)
def not_found(_error):
    return render_template("404.html"), 404


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
