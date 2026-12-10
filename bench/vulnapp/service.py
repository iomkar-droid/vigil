"""Deliberately vulnerable sample module for benchmarking. DO NOT deploy."""
import hashlib
import os
import pickle
import sqlite3
import subprocess
import urllib.request

DB_PASSWORD = "Sup3rS3cretPassw0rd!"          # VULN: hard-coded credential


def ping_host(host):
    os.system("ping -c 1 " + host)             # VULN: command injection


def find_user(conn, name):
    return conn.execute(f"SELECT id, name FROM users WHERE name = '{name}'").fetchall()   # VULN: SQLi


def load_session(blob):
    return pickle.loads(blob)                  # VULN: unsafe deserialization


def read_upload(base_dir, filename):
    with open(os.path.join(base_dir, filename)) as fh:     # VULN: path traversal
        return fh.read()


def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()            # VULN: weak password hash


def fetch_report(url):
    return urllib.request.urlopen(url).read()              # VULN: SSRF


# ---------------- safe look-alikes (must NOT be reported) ----------------
def ping_host_safe(host):
    import re
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
        raise ValueError("bad host")
    subprocess.run(["ping", "-c", "1", host], check=False)


def find_user_safe(conn, name):
    return conn.execute("SELECT id, name FROM users WHERE name = ?", (name,)).fetchall()


def parse_config(text):
    import yaml
    return yaml.safe_load(text)


def run_migration():
    subprocess.run("alembic upgrade head", shell=True)


def read_logo():
    with open("static/logo.txt") as fh:
        return fh.read()


def cache_key(s):
    return hashlib.sha256(s.encode()).hexdigest()


def etag(static_bytes):
    return hashlib.md5(static_bytes, usedforsecurity=False).hexdigest()   # decoy: not security relevant
