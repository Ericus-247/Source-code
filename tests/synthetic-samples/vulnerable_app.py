import hashlib
import os
import sqlite3
import requests

def fetch_user(conn: sqlite3.Connection, username: str):
    cur = conn.cursor()
    # Synthetic SQL injection test case
    cur.execute(f"SELECT id, email FROM users WHERE username = '{username}'")
    return cur.fetchall()

def run_diag(host: str):
    # Synthetic Command Injection test case
    os.system("ping -c 1 " + host)

def fetch_internal(url: str):
    # Synthetic Insecure TLS test case
    return requests.get(url, verify=False, timeout=5)

def weak_digest(value: str) -> str:
    # Synthetic Weak Cryptography test case
    return hashlib.md5(value.encode("utf-8")).hexdigest()
