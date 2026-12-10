from flask import Flask, render_template, request, jsonify
import re, time, hashlib
from datetime import datetime
from urllib.parse import urlparse

app = Flask(__name__)

# Demo user (password stored as SHA-256 hash, never plain text)
USERS = {"admin": hashlib.sha256("Secure@123".encode()).hexdigest()}
MAX_ATTEMPTS, LOCK_SECONDS = 3, 30
attempts = {}      # username -> {"count": n, "locked_until": t}
logs = []          # security event log

def log(event, level="info"):
    logs.insert(0, {"time": datetime.now().strftime("%H:%M:%S"), "event": event, "level": level})
    del logs[50:]

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/api/password", methods=["POST"])
def check_password():
    pw = request.json.get("password", "")
    checks = {
        "At least 8 characters": len(pw) >= 8,
        "Uppercase letter": bool(re.search(r"[A-Z]", pw)),
        "Lowercase letter": bool(re.search(r"[a-z]", pw)),
        "Number": bool(re.search(r"\d", pw)),
        "Special character": bool(re.search(r"[^A-Za-z0-9]", pw)),
        "Not a common password": pw.lower() not in {"password", "123456", "qwerty", "admin", "12345678", "password123"},
    }
    score = sum(checks.values())
    strength = "Weak" if score <= 3 else "Medium" if score <= 5 else "Strong"
    log(f"Password checked: {strength}", "warn" if strength == "Weak" else "info")
    return jsonify({"score": score, "max": len(checks), "strength": strength, "checks": checks})

@app.route("/api/url", methods=["POST"])
def check_url():
    url = request.json.get("url", "").strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    host = urlparse(url).netloc.lower()
    flags = []
    if url.startswith("http://"): flags.append("Not using HTTPS")
    if re.match(r"^\d+\.\d+\.\d+\.\d+", host): flags.append("Uses an IP address instead of a domain")
    if "@" in url: flags.append("Contains '@' which can hide the real site")
    if len(url) > 75: flags.append("Very long URL")
    if host.count("-") >= 2: flags.append("Many hyphens in domain")
    if host.count(".") >= 4: flags.append("Too many subdomains")
    if any(w in url.lower() for w in ["login", "verify", "account", "update", "bank", "free", "prize"]):
        flags.append("Contains bait words (login, verify, prize...)")
    if any(host.endswith(t) for t in [".xyz", ".tk", ".top", ".zip", ".ml"]):
        flags.append("Suspicious domain ending")
    verdict = "Safe" if not flags else "Suspicious" if len(flags) <= 2 else "Dangerous"
    log(f"URL scanned ({verdict}): {host}", "danger" if verdict == "Dangerous" else "warn" if flags else "info")
    return jsonify({"verdict": verdict, "flags": flags})

@app.route("/api/login", methods=["POST"])
def login():
    user = request.json.get("username", "").strip()
    pw = request.json.get("password", "")
    now = time.time()
    a = attempts.setdefault(user, {"count": 0, "locked_until": 0})
    if a["locked_until"] > now:
        wait = int(a["locked_until"] - now)
        log(f"Blocked login for '{user}' (locked)", "danger")
        return jsonify({"ok": False, "message": f"Account locked. Try again in {wait}s."})
    if USERS.get(user) == hashlib.sha256(pw.encode()).hexdigest():
        a["count"] = 0
        log(f"Successful login: '{user}'")
        return jsonify({"ok": True, "message": f"Welcome, {user}. Login successful."})
    a["count"] += 1
    left = MAX_ATTEMPTS - a["count"]
    if left <= 0:
        a["locked_until"], a["count"] = now + LOCK_SECONDS, 0
        log(f"Brute-force detected: '{user}' locked for {LOCK_SECONDS}s", "danger")
        return jsonify({"ok": False, "message": f"Too many failed attempts. Locked for {LOCK_SECONDS}s."})
    log(f"Failed login for '{user}'", "warn")
    return jsonify({"ok": False, "message": f"Wrong username or password. {left} attempt(s) left."})

@app.route("/api/hash", methods=["POST"])
def make_hash():
    text = request.json.get("text", "")
    log("Hash generated")
    return jsonify({"md5": hashlib.md5(text.encode()).hexdigest(),
                    "sha256": hashlib.sha256(text.encode()).hexdigest()})

@app.route("/api/logs", methods=["GET", "DELETE"])
def get_logs():
    if request.method == "DELETE":
        logs.clear()
    return jsonify(logs)

if __name__ == "__main__":
    app.run(debug=True)
