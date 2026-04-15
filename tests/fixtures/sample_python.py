# WARNING: This file contains intentional security vulnerabilities for testing purposes.
# DO NOT use any of this code in production.

import hashlib
import os
import sqlite3
import subprocess

# ── Hardcoded secrets ─────────────────────────────────────────────────────────

AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

api_key = "sk-abcdefghijklmnopqrstuvwxyz123456"
password = "super_secret_password_123"

DATABASE_URL = "postgresql://admin:p4ssw0rd@db.example.com:5432/mydb"

PRIVATE_KEY_HEADER = "-----BEGIN RSA PRIVATE KEY-----"

JWT_TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"

# ── SQL Injection ─────────────────────────────────────────────────────────────

def get_user(request):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    user_id = request.GET.get("user_id")
    # Vulnerable: f-string interpolation in SQL
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return cursor.fetchone()


def search_products(request):
    conn = sqlite3.connect("products.db")
    cursor = conn.cursor()
    name = request.POST.get("name")
    # Vulnerable: string formatting in SQL
    query = "SELECT * FROM products WHERE name = '%s'" % name
    cursor.execute(query)
    return cursor.fetchall()


# ── Command Injection ─────────────────────────────────────────────────────────

def run_command(request):
    cmd = request.GET.get("cmd")
    # Vulnerable: os.system with user input
    os.system(f"echo {cmd}")


def process_file(request):
    filename = request.POST.get("filename")
    # Vulnerable: subprocess with shell=True
    result = subprocess.run(f"cat {filename}", shell=True, capture_output=True)
    return result.stdout


def evaluate_expression(request):
    expr = request.GET.get("expr")
    # Vulnerable: eval with user input
    return eval(request.POST.get("formula"))


# ── Path Traversal ────────────────────────────────────────────────────────────

def read_file(request):
    filename = request.GET.get("filename")
    # Vulnerable: open() with user-controlled path
    with open(request.GET.get("path")) as f:
        return f.read()


# ── Insecure Configuration ────────────────────────────────────────────────────

DEBUG = True

import requests
def fetch_data(url):
    # Vulnerable: SSL verification disabled
    return requests.get(url, verify=False)


def hash_password(password):
    # Weak: MD5 is not suitable for password hashing
    return hashlib.md5(password.encode()).hexdigest()


def compute_checksum(data):
    # Weak: SHA-1 has known collision vulnerabilities
    return hashlib.sha1(data).hexdigest()


ANALYTICS_URL = "http://analytics.example.com/track"
