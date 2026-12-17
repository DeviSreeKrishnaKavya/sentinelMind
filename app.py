import json
import logging
import os
import secrets
import sqlite3
from datetime import datetime, timezone

from flask import Flask, flash, g, jsonify, redirect, render_template, request, url_for
from flask_wtf.csrf import CSRFProtect
from dotenv import load_dotenv

from sentinelmind import services


load_dotenv()
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
csrf = CSRFProtect()


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.getenv("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=os.path.join(app.instance_path, "sentinelmind.sqlite3"),
        GROQ_API_KEY=os.getenv("GROQ_API_KEY", ""),
        GROQ_MODEL=os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"),
        HINDSIGHT_BASE_URL=os.getenv("HINDSIGHT_BASE_URL", ""),
        HINDSIGHT_API_KEY=os.getenv("HINDSIGHT_API_KEY", ""),
        HINDSIGHT_BANK_ID=os.getenv("HINDSIGHT_BANK_ID", "sentinelmind-incidents"),
        MAX_CONTENT_LENGTH=1024 * 1024,
    )
    if test_config:
        app.config.update(test_config)
    os.makedirs(app.instance_path, exist_ok=True)
    initialize_database(app)
    csrf.init_app(app)

    @app.before_request
    def open_database():
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row

    @app.teardown_request
    def close_database(_error=None):
        database = g.pop("db", None)
        if database is not None:
            database.close()

    @app.after_request
    def set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        )
        return response

    @app.get("/")
    def index():
        return render_template("index.html", incidents=load_incidents(g.db))

    @app.get("/api/examples")
    def examples():
        path = os.path.join(app.root_path, "data", "synthetic_incidents.json")
        with open(path, encoding="utf-8") as data_file:
            return jsonify(json.load(data_file))

    @app.post("/analyze")
    def analyze():
        description = request.form.get("description", "").strip()
        logs = request.form.get("logs", "").strip()
        if not description and not logs:
            flash("Enter an incident description, security logs, or both.", "error")
            return redirect(url_for("index"))
        if len(description) > 10_000 or len(logs) > 30_000:
            flash("Description and logs exceed the supported size limits.", "error")
            return redirect(url_for("index"))

        memory_texts = []
        memory_warning = None
        try:
            memory_texts = services.recall_confirmed_memories(
                app.config["HINDSIGHT_BASE_URL"],
                app.config["HINDSIGHT_API_KEY"],
                app.config["HINDSIGHT_BANK_ID"],
                f"Similar confirmed incident outcomes for: {description}\n{logs}",
            )
        except services.HindsightError as error:
            memory_warning = str(error)
            logger.warning("Hindsight recall unavailable.")

        try:
            analysis = services.analyze_incident(
                app.config["GROQ_API_KEY"],
                app.config["GROQ_MODEL"],
                description,
                logs,
                memory_texts,
            )
        except services.GroqError as error:
            logger.warning("Groq incident analysis unavailable.")
            flash(str(error), "error")
            return render_template("index.html", incidents=load_incidents(g.db)), 503

        incident_id = secrets.token_urlsafe(12)
        g.db.execute(
            """
            INSERT INTO incidents
                (id, created_at, description, security_logs, analysis_json,
                 memory_count, confirmed_outcome, memory_status, memory_error)
            VALUES (?, ?, ?, ?, ?, ?, NULL, 'not_confirmed', NULL)
            """,
            (
                incident_id,
                datetime.now(timezone.utc).isoformat(),
                description,
                logs,
                json.dumps(analysis),
                len(memory_texts),
            ),
        )
        g.db.commit()
        if memory_warning:
            flash(
                f"Analysis completed without Hindsight memory: {memory_warning}",
                "warning",
            )
        return redirect(url_for("index", _anchor=f"incident-{incident_id}"))

    @app.post("/incidents/<incident_id>/confirm")
    def confirm_outcome(incident_id):
        outcome = request.form.get("outcome", "").strip()
        if request.form.get("analyst_confirmed") != "yes":
            flash("Confirm that the outcome is analyst-verified before saving it.", "error")
            return redirect(url_for("index", _anchor=f"incident-{incident_id}"))
        if not outcome:
            flash("Enter the analyst-confirmed incident outcome.", "error")
            return redirect(url_for("index", _anchor=f"incident-{incident_id}"))
        if len(outcome) > 5_000:
            flash("The confirmed outcome must be 5,000 characters or fewer.", "error")
            return redirect(url_for("index", _anchor=f"incident-{incident_id}"))

        incident = g.db.execute(
            "SELECT id, confirmed_outcome FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()
        if incident is None:
            return "Incident not found.", 404
        if incident["confirmed_outcome"]:
            flash("This incident already has a confirmed outcome.", "warning")
            return redirect(url_for("index", _anchor=f"incident-{incident_id}"))

        g.db.execute(
            """
            UPDATE incidents
            SET confirmed_outcome = ?, memory_status = 'pending', memory_error = NULL
            WHERE id = ?
            """,
            (outcome, incident_id),
        )
        g.db.commit()
        persist_confirmed_outcome(incident_id, outcome)
        return redirect(url_for("index", _anchor=f"incident-{incident_id}"))

    @app.post("/incidents/<incident_id>/retry-memory")
    def retry_memory(incident_id):
        incident = g.db.execute(
            "SELECT confirmed_outcome, memory_status FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()
        if incident is None:
            return "Incident not found.", 404
        if not incident["confirmed_outcome"]:
            flash("Only analyst-confirmed outcomes can be stored in memory.", "error")
        elif incident["memory_status"] != "stored":
            persist_confirmed_outcome(incident_id, incident["confirmed_outcome"])
        else:
            flash("This outcome is already stored in Hindsight.", "info")
        return redirect(url_for("index", _anchor=f"incident-{incident_id}"))

    def persist_confirmed_outcome(incident_id, outcome):
        try:
            services.retain_confirmed_outcome(
                app.config["HINDSIGHT_BASE_URL"],
                app.config["HINDSIGHT_API_KEY"],
                app.config["HINDSIGHT_BANK_ID"],
                incident_id,
                outcome,
            )
        except services.HindsightError as error:
            g.db.execute(
                "UPDATE incidents SET memory_status = 'error', memory_error = ? WHERE id = ?",
                (str(error), incident_id),
            )
            g.db.commit()
            logger.warning("Hindsight retain unavailable.")
            flash(
                f"Outcome confirmed locally, but Hindsight did not store it: {error}",
                "warning",
            )
        else:
            g.db.execute(
                "UPDATE incidents SET memory_status = 'stored', memory_error = NULL WHERE id = ?",
                (incident_id,),
            )
            g.db.commit()
            flash("Analyst-confirmed outcome stored in Hindsight.", "success")

    @app.errorhandler(413)
    def request_too_large(_error):
        flash("The submitted request is too large.", "error")
        return render_template("index.html", incidents=load_incidents(g.db)), 413

    return app


def initialize_database(app):
    database_path = app.config["DATABASE"]
    if database_path != ":memory:":
        os.makedirs(os.path.dirname(database_path), exist_ok=True)
    database = sqlite3.connect(database_path)
    try:
        database.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                description TEXT NOT NULL,
                security_logs TEXT NOT NULL,
                analysis_json TEXT NOT NULL,
                memory_count INTEGER NOT NULL,
                confirmed_outcome TEXT,
                memory_status TEXT NOT NULL,
                memory_error TEXT
            )
            """
        )
        database.commit()
    finally:
        database.close()


def load_incidents(database):
    rows = database.execute(
        """
        SELECT id, created_at, description, security_logs, analysis_json,
               memory_count, confirmed_outcome, memory_status, memory_error
        FROM incidents
        ORDER BY created_at DESC
        LIMIT 25
        """
    ).fetchall()
    incidents = []
    for row in rows:
        incident = dict(row)
        incident["analysis"] = json.loads(incident.pop("analysis_json"))
        incidents.append(incident)
    return incidents


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=False)
