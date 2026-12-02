"""Browser-based operator controls for the protected workspace."""

import hashlib
import secrets
import sqlite3
import time
from datetime import UTC, datetime, timedelta

from flask import abort, g, redirect, render_template, request, session, url_for
from werkzeug.security import generate_password_hash

from .accounts import validate_password, validate_username
from .db import get_db
from .reviewed_threats import MAX_ENTRIES, exact_url, reviewed_threats
from .url_reputation import SOURCES, feed_revision, replace_feed

MODES = ("confirmed", "dangerous")
STATES = ("pending", "confirmed_false_positive", "dismissed")


def register_admin(app, root, list_reports, record_review):
    def key_digest():
        key = app.config["REVIEW_KEY"]
        return hashlib.sha256(key.encode()).hexdigest() if len(key) >= 32 else ""

    def authorized():
        digest = key_digest()
        return (
            bool(g.user and not g.extension and digest)
            and session.get("admin_until", 0) > time.time()
            and secrets.compare_digest(session.get("admin_key_digest", ""), digest)
        )

    @app.get("/admin")
    def admin_page():
        session.setdefault("csrf_token", secrets.token_hex(24))
        if not authorized():
            return render_template(
                "admin.html",
                admin=False,
                signed_in=bool(g.user and not g.extension),
                configured=bool(key_digest()),
            )
        db = get_db()
        query = request.args.get("q", "").strip()[:32]
        users = db.execute(
            "SELECT u.id,u.username,u.created_at,COALESCE(a.suspended,0) AS suspended "
            "FROM users u LEFT JOIN account_access a ON a.user_id=u.id "
            "WHERE lower(u.username) LIKE lower(?) ORDER BY u.id DESC LIMIT 100",
            (f"%{query}%",),
        ).fetchall()
        account_id = request.args.get("user_id", type=int)
        account = (
            db.execute(
                "SELECT u.id,u.username,COALESCE(a.suspended,0) AS suspended "
                "FROM users u LEFT JOIN account_access a ON a.user_id=u.id WHERE u.id=?",
                (account_id,),
            ).fetchone()
            if account_id
            else None
        )
        tokens = scans = []
        if account:
            tokens = db.execute(
                "SELECT id,extension_id,created_at FROM extension_tokens WHERE user_id=? ORDER BY id DESC LIMIT 100",
                (account_id,),
            ).fetchall()
            scans = db.execute(
                "SELECT id,kind,input,score,status,created_at FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 100",
                (account_id,),
            ).fetchall()
        state = request.args.get("state", "pending")
        if state not in STATES:
            abort(400)
        return render_template(
            "admin.html",
            admin=True,
            users=users,
            account=account,
            query=query,
            tokens=tokens,
            scans=scans,
            reports=list(list_reports(state)),
            state=state,
            states=STATES,
            reputation_sources=SOURCES,
            automatic_reputation=app.extensions["threat_refresher"].status(),
            reputation_feeds=feed_revision(
                db, datetime.now(UTC).isoformat(timespec="seconds")
            ),
            reputation_notice=session.pop("reputation_notice", None),
            current_user_id=g.user["id"],
            mode=db.execute(
                "SELECT block_mode FROM protection_settings WHERE id=1"
            ).fetchone()["block_mode"],
            rules=db.execute(
                "SELECT url,reason,expires_at FROM confirmed_urls ORDER BY url"
            ).fetchall(),
        )

    @app.post("/admin/<action>")
    def admin_action(action):
        if g.extension or not g.user:
            abort(403)
        form = request.form
        if action == "unlock":
            digest = key_digest()
            key = form.get("key", "")
            if (
                not digest
                or len(key) > 512
                or not secrets.compare_digest(
                    hashlib.sha256(key.encode()).hexdigest(), digest
                )
            ):
                abort(403, "The operator key was rejected.")
            session.update(admin_key_digest=digest, admin_until=int(time.time()) + 900)
            return redirect(url_for("admin_page"), 303)
        if not authorized():
            abort(403)
        if action == "lock":
            session.pop("admin_key_digest", None)
            session.pop("admin_until", None)
            return redirect(url_for("admin_page"), 303)
        db = get_db()
        if action == "policy":
            mode = form.get("mode")
            if mode not in MODES:
                raise ValueError("Choose a supported block mode.")
            with db:
                db.execute(
                    "UPDATE protection_settings SET block_mode=? WHERE id=1", (mode,)
                )
        elif action in ("import-reputation", "remove-reputation"):
            source = form.get("source")
            if source not in SOURCES:
                raise ValueError("Choose a supported reputation source.")
            if action == "import-reputation":
                upload = request.files.get("snapshot")
                if not upload:
                    raise ValueError("Upload a UTF-8 text snapshot.")
                try:
                    observed = datetime.fromisoformat(form.get("observed_at", ""))
                    values = upload.read().decode("utf-8-sig").splitlines()
                except ValueError, UnicodeError:
                    raise ValueError(
                        "Supply a UTF-8 text file and an ISO 8601 observation time."
                    ) from None
                count, expiry = replace_feed(
                    db, source, values, observed, datetime.now(UTC)
                )
                session["reputation_notice"] = (
                    f"Imported {count:,} exact URLs. Expires {expiry}."
                )
            else:
                with db:
                    db.execute(
                        "DELETE FROM url_reputation_feeds WHERE source=?", (source,)
                    )
                session["reputation_notice"] = "Removed the reputation snapshot."
            return redirect(url_for("admin_page", _anchor="url-reputation"), 303)
        elif action == "add-rules":
            hours = form.get("hours", type=int)
            reason = form.get("reason", "").strip()
            values = form.get("urls", "").splitlines()
            if hours is None or not 1 <= hours <= 168 or not 1 <= len(reason) <= 160:
                raise ValueError("Provide a reason and an expiry of 1 to 168 hours.")
            if not 1 <= len(values) <= MAX_ENTRIES:
                raise ValueError(f"Paste up to {MAX_ENTRIES} URLs, one per line.")
            host = request.host.split(":")[0]
            urls = {exact_url(value.strip(), host) for value in values if value.strip()}
            if not urls:
                raise ValueError("Enter at least one URL.")
            now = datetime.now(UTC)
            expires = (now + timedelta(hours=hours)).isoformat(timespec="seconds")
            with db:
                # Serialize concurrent list edits on both supported databases.
                db.execute(
                    "UPDATE protection_settings SET block_mode=block_mode WHERE id=1"
                )
                db.execute(
                    "DELETE FROM confirmed_urls WHERE expires_at<=?",
                    (now.isoformat(timespec="seconds"),),
                )
                existing = {
                    row["url"] for row in db.execute("SELECT url FROM confirmed_urls")
                }
                bundled = {entry["url"] for entry in reviewed_threats(root, host)}
                if len(existing | bundled | urls) > MAX_ENTRIES:
                    raise ValueError(
                        f"The active exact-URL list is limited to {MAX_ENTRIES} entries."
                    )
                for url in sorted(urls):
                    db.execute(
                        "INSERT INTO confirmed_urls (url,reason,expires_at) VALUES (?,?,?) "
                        "ON CONFLICT (url) DO UPDATE SET reason=excluded.reason,expires_at=excluded.expires_at",
                        (url, reason, expires),
                    )
        elif action == "remove-rule":
            with db:
                db.execute(
                    "DELETE FROM confirmed_urls WHERE url=?", (form.get("url", ""),)
                )
        elif action == "review":
            decision = form.get("decision")
            report_id = form.get("report_id", type=int)
            if (
                not report_id
                or decision not in STATES[1:]
                or not record_review(report_id, decision)
            ):
                abort(404, "Pending report not found.")
        elif action in (
            "rename-account",
            "reset-password",
            "suspend-account",
            "reactivate-account",
        ):
            user_id = form.get("user_id", type=int)
            if not user_id or user_id == g.user["id"] and action != "rename-account":
                abort(400, "Use another operator account to change your own access.")
            if action == "rename-account":
                username = validate_username(form.get("username"))
                try:
                    with db:
                        updated = db.execute(
                            "UPDATE users SET username=? WHERE id=?",
                            (username, user_id),
                        )
                        if not updated.rowcount:
                            abort(404, "Account not found.")
                except sqlite3.IntegrityError:
                    abort(409, "That username is already in use.")
            else:
                password_hash = None
                suspended = None
                if action == "reset-password":
                    password = validate_password(form.get("password"))
                    if password != form.get("confirm_password"):
                        abort(400, "The passwords do not match.")
                    password_hash = generate_password_hash(password)
                else:
                    suspended = int(action == "suspend-account")
                with db:
                    # Lock the same account row used when issuing pairings.
                    updated = db.execute(
                        "UPDATE users SET username=username WHERE id=?", (user_id,)
                    )
                    if not updated.rowcount:
                        abort(404, "Account not found.")
                    if password_hash is not None:
                        db.execute(
                            "UPDATE users SET password_hash=? WHERE id=?",
                            (password_hash, user_id),
                        )
                    db.execute(
                        "INSERT INTO account_access (user_id,suspended,generation) VALUES (?,COALESCE(?,0),1) "
                        "ON CONFLICT (user_id) DO UPDATE SET "
                        "suspended=COALESCE(?,account_access.suspended),generation=account_access.generation+1",
                        (user_id, suspended, suspended),
                    )
                    db.execute(
                        "DELETE FROM extension_tokens WHERE user_id=?", (user_id,)
                    )
            return redirect(
                url_for("admin_page", user_id=user_id, _anchor="account"), 303
            )
        elif action in ("revoke-token", "delete-scan", "clear-history", "revoke-all"):
            user_id = form.get("user_id", type=int)
            row_id = form.get("row_id", type=int)
            if not user_id:
                abort(400)
            with db:
                if action == "revoke-token":
                    db.execute(
                        "DELETE FROM extension_tokens WHERE id=? AND user_id=?",
                        (row_id, user_id),
                    )
                elif action == "delete-scan":
                    db.execute(
                        "DELETE FROM scans WHERE id=? AND user_id=?", (row_id, user_id)
                    )
                elif action == "revoke-all":
                    if form.get("confirm") != "REVOKE":
                        abort(
                            400,
                            "Type REVOKE to disconnect every pairing for this account.",
                        )
                    db.execute(
                        "DELETE FROM extension_tokens WHERE user_id=?", (user_id,)
                    )
                else:
                    if form.get("confirm") != "DELETE":
                        abort(400, "Type DELETE to clear this account's history.")
                    db.execute("DELETE FROM scans WHERE user_id=?", (user_id,))
            return redirect(
                url_for("admin_page", user_id=user_id, _anchor="account"), 303
            )
        else:
            abort(404)
        return redirect(url_for("admin_page"), 303)
