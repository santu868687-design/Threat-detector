import csv
import hashlib
import io
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import UTC, datetime, timedelta
from functools import wraps
from pathlib import Path

import click

from flask import Flask, abort, g, jsonify, render_template, request, send_file, session
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

from .accounts import active_session_account, validate_password, validate_username
from .admin import register_admin
from .db import close_db, get_db, init_db, record_scan, scan_dict
from .detection import Detector, DetectionUnavailable
from .extension_install import STORES, release_xpi, store_link
from .message_context import match_message, message_evidence
from .page_evidence import apply_page_evidence, parse_page_metrics, parse_page_signals
from .page_identity import apply_page_identity, identity_policy, parse_page_identity
from .reviewed_threats import exact_url, protection_policy, protection_profile
from .url_reputation import match_reputation, register_reputation_cli
from .threat_refresh import ThreatRefresher

ROOT = Path(__file__).resolve().parents[1]
CHROME_ID = r"[a-p]{32}"
FIREFOX_ID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
EXT_ID = re.compile(f"(?:{CHROME_ID}|{FIREFOX_ID})")
EXT_ORIGIN = re.compile(
    f"(?:chrome-extension://({CHROME_ID})|moz-extension://({FIREFOX_ID}))"
)


def extension_origin_id(origin):
    match = EXT_ORIGIN.fullmatch(origin or "")
    return (match[1] or match[2]) if match else None


def create_app(test_config=None):
    app = Flask(__name__, instance_path=str(ROOT / "instance"))
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    hosted = os.environ.get("PHISHGUARD_HOSTED") == "1"
    public_host = os.environ.get("RENDER_EXTERNAL_HOSTNAME")
    secret = os.environ.get("PHISHGUARD_SECRET_KEY")
    database_url = os.environ.get("DATABASE_URL") if hosted else None
    if hosted:
        if not public_host or not database_url or not secret or len(secret) < 32:
            raise RuntimeError(
                "Hosted mode requires a public host, database URL and strong secret."
            )
        app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1)
    else:
        secret_path = Path(app.instance_path) / "secret.key"
        if not secret_path.exists():
            try:
                with secret_path.open("x") as f:
                    f.write(secrets.token_hex(32))
            except FileExistsError:
                pass
        secret = secret_path.read_text().strip()
    app.config.update(
        SECRET_KEY=secret,
        DATABASE_URL=database_url,
        TRUSTED_HOSTS=[public_host] if hosted else ["localhost", "127.0.0.1"],
        SESSION_COOKIE_SECURE=hosted,
        HOSTED=hosted,
        EXTENSION_STORE_URLS={
            browser: os.environ.get(f"PHISHGUARD_{browser.upper()}_STORE_URL", "")
            for browser in STORES
        },
        EXTENSION_XPI=ROOT / "releases" / "ai-phishguard.xpi",
        REVIEW_KEY=os.environ.get("PHISHGUARD_REVIEW_KEY", ""),
        PAGE_MODEL_ENABLED=os.environ.get("PHISHGUARD_EXPERIMENTAL_PAGE_MODEL") == "1",
        AUTO_REPUTATION_ENABLED=os.environ.get("PHISHGUARD_AUTO_REPUTATION", "1")
        == "1",
        DATABASE=str(ROOT / "instance" / "phishguard.sqlite3"),
        MAX_CONTENT_LENGTH=1024 * 1024,
        MAX_BULK_URLS=100,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    )
    if test_config:
        app.config.update(test_config)
        app.config.setdefault("TESTING", False)
        if app.config["TESTING"] and "AUTO_REPUTATION_ENABLED" not in test_config:
            app.config["AUTO_REPUTATION_ENABLED"] = False
    app.extensions["detector"] = Detector(
        ROOT, page_model=app.config["PAGE_MODEL_ENABLED"]
    )
    app.extensions["login_failures"] = {}
    app.extensions["rate_lock"] = threading.Lock()
    app.extensions["threat_refresher"] = ThreatRefresher(app)
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()
    register_reputation_cli(app)

    def api_error(message, status=400):
        return jsonify(error=message), status

    @app.before_request
    def identity_and_origin():
        g.user = None
        g.extension = False
        g.extension_id = None
        auth = request.headers.get("Authorization", "")
        origin = request.headers.get("Origin")
        if request.path == "/api/operator/warning-reports":
            key = app.config["REVIEW_KEY"]
            if (
                origin
                or len(key) < 32
                or not secrets.compare_digest(auth.encode(), ("Bearer " + key).encode())
            ):
                return api_error("Operator access required.", 401)
            return None
        origin_id = extension_origin_id(origin)
        if request.method == "OPTIONS" and request.path.startswith("/api/"):
            if not origin_id:
                return api_error("Origin is not permitted.", 403)
            known = (
                get_db()
                .execute(
                    "SELECT 1 FROM extension_tokens WHERE extension_id=? LIMIT 1",
                    (origin_id,),
                )
                .fetchone()
            )
            return (
                ("", 204)
                if known
                else api_error("Pair this extension in the dashboard first.", 403)
            )
        if auth:
            if not auth.startswith("Bearer ") or len(auth) > 256:
                return api_error("Invalid extension token.", 401)
            token_hash = hashlib.sha256(auth[7:].encode()).hexdigest()
            row = (
                get_db()
                .execute(
                    "SELECT u.id,u.username,t.extension_id FROM extension_tokens t "
                    "JOIN users u ON u.id=t.user_id LEFT JOIN account_access a ON a.user_id=u.id "
                    "WHERE t.token_hash=? AND COALESCE(a.suspended,0)=0",
                    (token_hash,),
                )
                .fetchone()
            )
            ext_id = request.headers.get("X-Extension-ID")
            if (
                not row
                or ext_id != row["extension_id"]
                or (origin and origin_id != ext_id)
            ):
                return api_error("Extension pairing is invalid or revoked.", 401)
            g.user, g.extension, g.extension_id = dict(row), True, ext_id
        elif session.get("user_id"):
            row = active_session_account(
                get_db(), session["user_id"], session.get("account_generation", 0)
            )
            g.user = dict(row) if row else None
        if origin and not g.extension and origin != request.host_url.rstrip("/"):
            return api_error("Cross-origin browser requests are not permitted.", 403)
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and not g.extension:
            expected = session.get("csrf_token")
            supplied = (
                request.form.get("csrf_token", "")
                if request.path.startswith("/admin/")
                else request.headers.get("X-CSRF-Token", "")
            )
            if not expected or not secrets.compare_digest(
                expected.encode(), supplied.encode()
            ):
                return api_error(
                    "Session expired. Refresh the page and try again.", 403
                )

    @app.after_request
    def response_headers(response):
        if g.get("user"):
            response.headers["X-PhishGuard-User"] = str(g.user["id"])
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        # Native form POSTs inherit the document policy. no-referrer can
        # serialize their Origin as null, even for this same-origin form.
        response.headers["Referrer-Policy"] = (
            "same-origin" if request.endpoint == "admin_page" else "no-referrer"
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        origin = request.headers.get("Origin", "")
        origin_id = extension_origin_id(origin)
        if origin_id:
            known = (
                get_db()
                .execute(
                    "SELECT 1 FROM extension_tokens WHERE extension_id=? LIMIT 1",
                    (origin_id,),
                )
                .fetchone()
            )
            if known:
                response.headers["Access-Control-Allow-Origin"] = origin
                response.headers["Vary"] = "Origin"
                response.headers["Access-Control-Allow-Headers"] = (
                    "Authorization, Content-Type, X-Extension-ID"
                )
                response.headers["Access-Control-Allow-Methods"] = (
                    "GET, POST, DELETE, OPTIONS"
                )
        return response

    @app.errorhandler(HTTPException)
    def handle_http(error):
        return (
            api_error(error.description, error.code)
            if request.path.startswith("/api/")
            else (render_template("error.html", message=error.description), error.code)
        )

    @app.errorhandler(DetectionUnavailable)
    def handle_unavailable(error):
        return api_error(str(error), 503)

    @app.errorhandler(ValueError)
    def handle_value(error):
        return api_error(str(error), 400)

    def authenticated(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not g.user:
                return api_error("Please sign in first.", 401)
            return fn(*args, **kwargs)

        return wrapped

    def web_only(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if g.extension:
                return api_error(
                    "Use the signed-in web dashboard for account settings.", 403
                )
            return fn(*args, **kwargs)

        return wrapped

    def body():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ValueError("Send a JSON object.")
        return data

    @app.get("/")
    def index():
        links = {
            browser: store_link(
                browser, app.config["EXTENSION_STORE_URLS"].get(browser, "")
            )
            for browser in STORES
        }
        return render_template(
            "index.html",
            hosted=app.config["HOSTED"],
            extension_links=links,
            firefox_xpi=bool(release_xpi(ROOT, app.config["EXTENSION_XPI"])),
        )

    @app.get("/extensions/ai-phishguard.xpi")
    def install_firefox():
        path = release_xpi(ROOT, app.config["EXTENSION_XPI"])
        if path is None:
            abort(404)
        return send_file(path, mimetype="application/x-xpinstall", as_attachment=False)

    @app.get("/api/session")
    def current_session():
        session.setdefault("csrf_token", secrets.token_hex(24))
        return jsonify(
            user={"id": g.user["id"], "username": g.user["username"]}
            if g.user
            else None,
            csrf_token=session["csrf_token"],
        )

    @app.post("/api/auth/<action>")
    @web_only
    def auth(action):
        if action == "logout":
            session.clear()
            return jsonify(ok=True)
        if action not in ("register", "login"):
            return api_error("Unknown account action.", 404)
        data = body()
        username = validate_username(data.get("username"))
        password = validate_password(data.get("password"))
        key = (request.remote_addr, username.lower())
        now = time.monotonic()
        with app.extensions["rate_lock"]:
            failures = app.extensions["login_failures"]
            # Bound memory for the local service.
            if len(failures) > 1000:
                failures.clear()
            attempts = [t for t in failures.get(key, []) if now - t < 600]
            if len(attempts) >= 8:
                return api_error("Too many attempts. Try again in ten minutes.", 429)
            failures[key] = attempts + [now]
        db = get_db()
        generation = 0
        if action == "register":
            try:
                with db:
                    cur = db.execute(
                        "INSERT INTO users (username,password_hash) VALUES (?,?) RETURNING id",
                        (username, generate_password_hash(password)),
                    )
                    user = {"id": cur.fetchone()["id"], "username": username}
            except sqlite3.IntegrityError:
                return api_error("That username is already registered.", 409)
        else:
            row = db.execute(
                "SELECT u.id,u.username,u.password_hash,COALESCE(a.generation,0) AS generation "
                "FROM users u LEFT JOIN account_access a ON a.user_id=u.id "
                "WHERE lower(u.username)=lower(?) AND COALESCE(a.suspended,0)=0",
                (username,),
            ).fetchone()
            if not row or not check_password_hash(row["password_hash"], password):
                return api_error("Incorrect username or password.", 401)
            user = {"id": row["id"], "username": row["username"]}
            generation = row["generation"]
        with app.extensions["rate_lock"]:
            app.extensions["login_failures"].pop(key, None)
        session.clear()
        session.update(
            user_id=user["id"],
            account_generation=generation,
            csrf_token=secrets.token_hex(24),
        )
        session.permanent = True
        return jsonify(user=user, csrf_token=session["csrf_token"])

    @app.get("/healthz")
    def health():
        get_db().execute("SELECT 1")
        return jsonify(ok=True)

    def active_policy():
        app.extensions["threat_refresher"].maybe_refresh()
        return protection_policy(ROOT, get_db(), request.host.split(":")[0])

    def analyze(kind, value, metrics=None):
        detector = app.extensions["detector"]
        if kind != "url":
            return detector.analyze(kind, value)
        policy = active_policy()
        if isinstance(value, str) and len(value.strip()) <= 4096:
            value = value.strip()
            try:
                url = exact_url(value, request.host.split(":")[0])
            except ValueError:
                url = None
            reviewed = next(
                (row for row in policy["reviewed_threats"] if row["url"] == url), None
            )
            match = (
                ("operator-reviewed", "Dangerous")
                if reviewed
                else match_reputation(get_db(), value, policy["reputation_feeds"])
            )
            if match:
                source, status = match
                profile = protection_profile(detector.profile(), policy)
                reason = (
                    reviewed["reason"] if reviewed else f"Exact URL match in {source}."
                )
                return {
                    "kind": "url",
                    "input": value,
                    "score": 100 if status == "Dangerous" else 0,
                    "status": status,
                    "confirmed_threat": status == "Dangerous",
                    "reputation_source": source,
                    "model_version": source,
                    "policy_version": profile.get("policy_version", "reviewed"),
                    "revision": profile["revision"],
                    "flags": [reason],
                    "model_signals": [],
                    "thresholds": {"suspicious": 30, "dangerous": 70},
                    "summary": reason,
                    "score_meaning": "Exact URL reputation policy score.",
                    "limitations": "Exact URL reputation match. No page or file contents were inspected.",
                }
        result = (
            detector.analyze(kind, value, metrics)
            if metrics is not None
            else detector.analyze(kind, value)
        )
        result["revision"] = protection_profile(
            {"revision": result["revision"]}, policy
        )["revision"]
        result["protection_coverage"] = {
            "active_reputation_sources": [
                feed["source"] for feed in policy["reputation_feeds"]
            ],
            "automatic_refresh": app.extensions["threat_refresher"].status(),
        }
        if not any(
            feed["source"] in ("openphish", "urlhaus")
            for feed in policy["reputation_feeds"]
        ):
            result["coverage_note"] = (
                "No active phishing or malware threat snapshot is installed. This verdict uses the available model and page evidence."
            )
        return result

    @app.get("/api/protection-profile")
    @authenticated
    def profile():
        policy = active_policy()
        latest_message = (
            get_db()
            .execute(
                "SELECT MAX(id) AS id FROM scans WHERE user_id=? AND kind='message'",
                (g.user["id"],),
            )
            .fetchone()
        )
        return jsonify(
            threat_feed_status=app.extensions["threat_refresher"].status(),
            message_context_revision=latest_message["id"],
            **protection_profile(app.extensions["detector"].profile(), policy),
            account={"id": g.user["id"], "username": g.user["username"]},
        )

    @app.post("/api/scan")
    @authenticated
    def scan():
        data = body()
        kind = data.get("kind", "url")
        if g.extension and kind != "url":
            return api_error("Extension tokens can scan URLs only.", 403)
        signals = metrics = identity = None
        if "page_signals" in data or "page_metrics" in data or "page_identity" in data:
            if not g.extension:
                return api_error(
                    "Page signals require a paired browser extension.", 403
                )
            signals = parse_page_signals(data.get("page_signals"))
            if "page_identity" in data:
                identity = parse_page_identity(
                    data["page_identity"], identity_policy(ROOT)
                )
            if "page_metrics" in data:
                metrics = parse_page_metrics(data["page_metrics"])
                if not app.config["PAGE_MODEL_ENABLED"]:
                    metrics = None
        request_id = data.get("request_id") if g.extension else None
        if request_id is not None and (
            not isinstance(request_id, str) or not 1 <= len(request_id) <= 128
        ):
            raise ValueError("Invalid navigation request identifier.")
        if request_id:
            old = (
                get_db()
                .execute(
                    "SELECT * FROM scans WHERE user_id=? AND request_id=?",
                    (g.user["id"], request_id),
                )
                .fetchone()
            )
            if old:
                return jsonify(scan_dict(old))
        result = analyze(kind, data.get("input", ""), metrics)
        if kind == "message":
            result["message_verification"] = message_evidence(result["input"])
        else:
            match_message(result, get_db(), g.user["id"])
            apply_page_evidence(result, signals)
            apply_page_identity(result, identity, identity_policy(ROOT))
            if identity is None:
                result["limitations"] += " Page identity was not inspected."
        try:
            saved = record_scan(
                g.user["id"], result, "extension" if g.extension else "web", request_id
            )
        except sqlite3.IntegrityError:
            if not request_id:
                raise
            old = (
                get_db()
                .execute(
                    "SELECT * FROM scans WHERE user_id=? AND request_id=?",
                    (g.user["id"], request_id),
                )
                .fetchone()
            )
            if not old:
                raise
            saved = scan_dict(old)
        return jsonify(saved), 201

    @app.post("/api/warning-reports")
    @authenticated
    def report_warning():
        data = body()
        scan_id, note = data.get("scan_id"), data.get("note", "")
        if type(scan_id) is not int or not 0 < scan_id <= 2147483647:
            raise ValueError("Choose a scan to report.")
        if not isinstance(note, str) or len(note) > 500 or "\x00" in note:
            raise ValueError("Use up to 500 characters for your note.")
        db = get_db()
        with db:
            report = db.execute(
                "INSERT INTO warning_reports (scan_id,note) "
                "SELECT id,? FROM scans WHERE id=? AND user_id=? AND kind='url' "
                "AND status IN ('Suspicious','Dangerous') "
                "ON CONFLICT (scan_id) DO NOTHING RETURNING id",
                (note.strip(), scan_id, g.user["id"]),
            ).fetchone()
            if report:
                return jsonify(ok=True), 201
            existing = db.execute(
                "SELECT 1 FROM warning_reports r JOIN scans s ON s.id=r.scan_id "
                "WHERE s.id=? AND s.user_id=?",
                (scan_id, g.user["id"]),
            ).fetchone()
        return jsonify(ok=True) if existing else api_error("Warning not found.", 404)

    decisions = ("confirmed_false_positive", "dismissed")

    def list_reports(state):
        rows = get_db().execute(
            "SELECT r.id,r.note,r.state,r.created_at,s.input,s.status,s.result FROM warning_reports r "
            "JOIN scans s ON s.id=r.scan_id WHERE r.state=? ORDER BY r.id LIMIT 100",
            (state,),
        )
        for row in rows:
            output = dict(row)
            output["model_version"] = json.loads(output.pop("result"))["model_version"]
            yield output

    def record_review(report_id, decision):
        db = get_db()
        with db:
            updated = db.execute(
                "UPDATE warning_reports SET state=? WHERE id=? AND state='pending'",
                (decision, report_id),
            )
            return bool(updated.rowcount)

    register_admin(app, ROOT, list_reports, record_review)

    @app.route("/api/operator/warning-reports", methods=["GET", "PATCH"])
    def operator_reports():
        if request.method == "GET":
            state = request.args.get("state", "pending")
            if state not in ("pending", *decisions):
                raise ValueError("Choose a valid report state.")
            return jsonify(reports=list(list_reports(state)))
        data = body()
        report_id, decision = data.get("report_id"), data.get("decision")
        if (
            type(report_id) is not int
            or not 0 < report_id <= 2147483647
            or decision not in decisions
        ):
            raise ValueError("Choose a pending report and a valid decision.")
        if not record_review(report_id, decision):
            return api_error("Pending report not found.", 404)
        return jsonify(ok=True)

    @app.cli.command("review-warnings")
    @click.option("--report-id", type=int)
    @click.option("--decision", type=click.Choice(decisions))
    @click.option(
        "--state", type=click.Choice(("pending", *decisions)), default="pending"
    )
    def review_warnings(report_id, decision, state):
        """Inspect pending reports or record an operator review."""
        if (report_id is None) != (decision is None):
            raise click.UsageError("Provide both --report-id and --decision.")
        if report_id is not None:
            if not record_review(report_id, decision):
                raise click.ClickException("Pending report not found.")
            click.echo("Review recorded.")
            return
        for output in list_reports(state):
            click.echo(json.dumps(output))

    @app.post("/api/bulk")
    @authenticated
    @web_only
    def bulk():
        if request.files:
            upload = request.files.get("file")
            if not upload or not upload.filename.lower().endswith((".txt", ".csv")):
                raise ValueError("Upload a UTF-8 CSV or TXT file.")
            try:
                text = upload.read().decode("utf-8-sig")
            except UnicodeDecodeError:
                raise ValueError("Use UTF-8 encoded text.") from None
            if upload.filename.lower().endswith(".csv"):
                try:
                    parsed = list(csv.reader(io.StringIO(text), strict=True))
                except csv.Error:
                    raise ValueError("The CSV file is malformed.") from None
                index = 0
                if parsed:
                    first = [s.strip().lower() for s in parsed[0]]
                    if "url" in first:
                        index = first.index("url")
                        parsed = parsed[1:]
                    elif len(first) != 1:
                        raise ValueError(
                            "CSV requires a URL column named url, or one URL per row."
                        )
                values = [
                    row[index].strip() if len(row) > index else ""
                    for row in parsed
                    if row
                ]
            else:
                values = text.splitlines()
        else:
            data = body()
            text = data.get("urls", "")
            if not isinstance(text, str):
                raise ValueError("Paste one URL per line.")
            values = text.splitlines()
        values = [s.strip() for s in values if s.strip()]
        if not values or len(values) > app.config["MAX_BULK_URLS"]:
            raise ValueError(
                f"Submit between 1 and {app.config['MAX_BULK_URLS']} URLs."
            )
        results = []
        for i, value in enumerate(values, 1):
            try:
                result = analyze("url", value)
                results.append(
                    {"row": i, "result": record_scan(g.user["id"], result, "bulk")}
                )
            except (ValueError, DetectionUnavailable) as error:
                results.append({"row": i, "input": value[:4096], "error": str(error)})
        return jsonify(
            results=results,
            successful=sum("result" in r for r in results),
            total=len(results),
        )

    def filtered_query():
        clauses, params = ["user_id=?"], [g.user["id"]]
        for key, choices in (
            ("kind", ("url", "message")),
            ("status", ("Safe", "Suspicious", "Dangerous")),
        ):
            value = request.args.get(key, "")
            if value:
                if value not in choices:
                    raise ValueError("Invalid history filter.")
                clauses.append(f"{key}=?")
                params.append(value)
        return " AND ".join(clauses), params

    @app.get("/api/history")
    @authenticated
    def history():
        where, params = filtered_query()
        try:
            page = max(1, int(request.args.get("page", 1)))
        except ValueError:
            raise ValueError("Page must be a number.") from None
        rows = (
            get_db()
            .execute(
                f"SELECT * FROM scans WHERE {where} ORDER BY id DESC LIMIT 20 OFFSET ?",
                (*params, (page - 1) * 20),
            )
            .fetchall()
        )
        count = (
            get_db()
            .execute(f"SELECT COUNT(*) AS total FROM scans WHERE {where}", params)
            .fetchone()["total"]
        )
        return jsonify(
            scans=[scan_dict(r) for r in rows], total=count, page=page, page_size=20
        )

    @app.delete("/api/history")
    @authenticated
    @web_only
    def clear_history():
        db = get_db()
        with db:
            db.execute("DELETE FROM scans WHERE user_id=?", (g.user["id"],))
        return jsonify(ok=True)

    @app.delete("/api/history/<int:scan_id>")
    @authenticated
    @web_only
    def delete_scan(scan_id):
        db = get_db()
        with db:
            cur = db.execute(
                "DELETE FROM scans WHERE id=? AND user_id=?", (scan_id, g.user["id"])
            )
        return jsonify(ok=True) if cur.rowcount else api_error("Scan not found.", 404)

    @app.get("/api/history/export")
    @authenticated
    @web_only
    def export():
        where, params = filtered_query()
        out = io.StringIO(newline="")
        writer = csv.writer(out)
        writer.writerow(
            [
                "timestamp",
                "kind",
                "input",
                "risk_score",
                "status",
                "source",
                "model_version",
            ]
        )
        for row in get_db().execute(
            f"SELECT * FROM scans WHERE {where} ORDER BY id DESC", params
        ):
            result = json.loads(row["result"])
            text = row["input"]
            if text.lstrip().startswith(("=", "+", "-", "@")):
                text = "'" + text
            writer.writerow(
                [
                    row["created_at"],
                    row["kind"],
                    text,
                    row["score"],
                    row["status"],
                    row["source"],
                    result["model_version"],
                ]
            )
        return app.response_class(
            out.getvalue(),
            mimetype="text/csv",
            headers={
                "Content-Disposition": "attachment; filename=phishguard-history.csv"
            },
        )

    @app.get("/api/analytics")
    @authenticated
    def analytics():
        db, uid = get_db(), g.user["id"]
        counts = {
            "url": {"Safe": 0, "Suspicious": 0, "Dangerous": 0},
            "message": {"Safe": 0, "Suspicious": 0, "Dangerous": 0},
        }
        for r in db.execute(
            "SELECT kind,status,COUNT(*) AS n FROM scans WHERE user_id=? GROUP BY kind,status",
            (uid,),
        ):
            counts[r["kind"]][r["status"]] = r["n"]
        trend = [
            dict(r)
            for r in db.execute(
                "SELECT substr(created_at,1,10) AS day,status,COUNT(*) AS count FROM scans WHERE user_id=? AND created_at>=? GROUP BY day,status ORDER BY day",
                (uid, (datetime.now(UTC).date() - timedelta(days=13)).isoformat()),
            )
        ]
        return jsonify(
            counts=counts,
            trend=trend,
            totals={k: sum(v.values()) for k, v in counts.items()},
            timezone="UTC",
        )

    @app.route("/api/extension-tokens", methods=["GET", "POST", "DELETE"])
    @authenticated
    @web_only
    def extension_tokens():
        db, uid = get_db(), g.user["id"]
        if request.method == "GET":
            return jsonify(
                tokens=[
                    dict(r)
                    for r in db.execute(
                        "SELECT id,extension_id,created_at FROM extension_tokens WHERE user_id=? ORDER BY id DESC",
                        (uid,),
                    )
                ]
            )
        if request.method == "DELETE":
            token_id = body().get("id")
            if not isinstance(token_id, int):
                raise ValueError("Select a token to revoke.")
            with db:
                db.execute(
                    "DELETE FROM extension_tokens WHERE id=? AND user_id=?",
                    (token_id, uid),
                )
            return jsonify(ok=True)
        ext_id = body().get("extension_id", "")
        if not isinstance(ext_id, str) or not EXT_ID.fullmatch(ext_id):
            raise ValueError("Paste the pairing ID shown in the extension popup.")
        token = secrets.token_urlsafe(32)
        with db:
            # Serialize issuance with administrator access changes for this user.
            db.execute("UPDATE users SET username=username WHERE id=?", (uid,))
            if not active_session_account(
                db, uid, session.get("account_generation", 0)
            ):
                return api_error("Please sign in again before pairing.", 401)
            cur = db.execute(
                "INSERT INTO extension_tokens(user_id,token_hash,extension_id) VALUES(?,?,?) RETURNING id",
                (uid, hashlib.sha256(token.encode()).hexdigest(), ext_id),
            )
            token_id = cur.fetchone()["id"]
        return jsonify(id=token_id, token=token, extension_id=ext_id), 201

    @app.get("/api/model-report")
    @authenticated
    def reports():
        result = {}
        for kind in ("url", "message"):
            try:
                pointer = app.extensions["detector"].pointer(kind)
                filename = pointer.get("report", f"{kind}-report.json")
                if Path(filename).name != filename:
                    raise DetectionUnavailable("Invalid report path.")
            except DetectionUnavailable:
                result[kind] = None
                continue
            path = ROOT / "models" / filename
            result[kind] = (
                json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
            )
        return jsonify(result)

    return app
