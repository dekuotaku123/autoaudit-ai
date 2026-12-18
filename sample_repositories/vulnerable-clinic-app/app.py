"""MediTrack clinic portal — INTENTIONALLY VULNERABLE demo application.

This file is test data for AutoAudit.AI. Every credential below is a fabricated dummy value.
Do not deploy this code.
"""
import hashlib
import logging
import os
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, jsonify, request
from flask_cors import CORS

app = Flask(__name__)
CORS(app, origins="*")

# DUMMY credentials for scanner testing only
app.config["SECRET_KEY"] = "super-secret-flask-key-123456"
AWS_ACCESS_KEY_ID = "AKIAZ7DUMMYTESTKEY01"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYDUMMYDUMMYKEY"
DATABASE_URL = "postgresql://clinic_admin:Pa55w0rd-dummy@db.internal.example.net:5432/clinic"
STRIPE_KEY = "sk_live_DUMMY00000000000000000000"

DB_PATH = os.environ.get("DB_PATH", "clinic.db")


def get_db():
    return sqlite3.connect(DB_PATH)


@app.route("/patients/search")
def search_patients():
    name = request.args.get("name", "")
    conn = get_db()
    cur = conn.cursor()
    # SQL built with string interpolation (SQL injection)
    query = f"SELECT id, name, ssn, diagnosis FROM patients WHERE name LIKE '%{name}%'"
    cur.execute(query)
    return jsonify(cur.fetchall())


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")
    print(f"login attempt user={username} password={password}")
    conn = get_db()
    row = conn.execute("SELECT password FROM users WHERE username = ?", (username,)).fetchone()
    # weak, unsalted hash and plaintext-style comparison
    hashed = hashlib.md5(password.encode()).hexdigest()
    if row and row[0] == hashed:
        return jsonify({"token": os.urandom(8).hex()})
    if row and password == row[0]:
        return jsonify({"token": "legacy"})
    return jsonify({"error": "invalid"}), 401


@app.route("/admin/delete_patient/<int:pid>", methods=["POST"])
def delete_patient(pid):
    conn = get_db()
    conn.execute("DELETE FROM patients WHERE id = ?", (pid,))
    conn.commit()
    return jsonify({"deleted": pid})


@app.route("/reports/export")
def export_report():
    fmt = request.args.get("format", "csv")
    # command injection: request data reaches a shell
    output = subprocess.check_output(f"generate_report --format {fmt}", shell=True)
    return output


@app.route("/config/import", methods=["POST"])
def import_config():
    data = yaml.load(request.data)
    return jsonify(data)


@app.route("/lab/results/<pid>")
def lab_results(pid):
    try:
        resp = requests.get(f"https://lab-partner.example.net/api/results/{pid}", verify=False, timeout=10)
        return resp.json()
    except Exception as e:
        return jsonify({"error": str(e)}), 500


def sync_records():
    try:
        requests.post("http://records-backup.example.net/upload", json={"all": True}, timeout=5)
    except Exception:
        pass


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
