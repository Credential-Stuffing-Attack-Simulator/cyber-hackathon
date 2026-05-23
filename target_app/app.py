from flask import Flask, request, jsonify, render_template_string
from datetime import datetime, timedelta
import csv
import os
import time
from collections import defaultdict, deque


app = Flask(__name__)

# -----------------------------
# Fake lab users only
# -----------------------------
USERS = {
    "admin": "Admin@123",
    "student1": "password123",
    "student2": "qwerty123",
    "demo": "demo123",
    "test": "test123",
    "alice": "alice123",
    "bob": "bob123",
}

LOG_DIR = "logs"
LOG_FILE = os.path.join(LOG_DIR, "attempts.csv")
os.makedirs(LOG_DIR, exist_ok=True)


# -----------------------------
# In-memory rate-limit storage
# -----------------------------
ip_failures = defaultdict(deque)
username_failures = defaultdict(deque)
user_agent_failures = defaultdict(deque)


# -----------------------------
# Config
# -----------------------------
WINDOW_SECONDS = 60

# Weak IP limiter threshold
IP_FAILURE_LIMIT = 5

# Weak User-Agent limiter threshold
UA_FAILURE_LIMIT = 5

# Strong mitigation thresholds
REAL_IP_FAILURE_LIMIT = 8
USERNAME_FAILURE_LIMIT = 5

# Only these proxy IPs are trusted to send X-Forwarded-For.
# In this local demo, we intentionally do not trust the attacker.
TRUSTED_PROXY_IPS = {"172.18.0.1"}


def now_utc():
    return datetime.utcnow()


def clean_old_attempts(bucket, window_seconds=WINDOW_SECONDS):
    cutoff = now_utc() - timedelta(seconds=window_seconds)

    while bucket and bucket[0] < cutoff:
        bucket.popleft()


def init_log_file():
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, "w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow([
                "timestamp",
                "mode",
                "username",
                "source_ip_used",
                "real_remote_addr",
                "x_forwarded_for",
                "user_agent",
                "success",
                "status",
                "reason"
            ])


def log_attempt(
    mode,
    username,
    source_ip_used,
    real_remote_addr,
    x_forwarded_for,
    user_agent,
    success,
    status,
    reason
):
    init_log_file()

    with open(LOG_FILE, "a", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow([
            datetime.now().isoformat(timespec="seconds"),
            mode,
            username,
            source_ip_used,
            real_remote_addr,
            x_forwarded_for,
            user_agent,
            success,
            status,
            reason
        ])


def get_real_source_ip():
    """
    This is the actual network source seen by Flask.
    For local testing, this is usually 127.0.0.1.
    """
    return request.remote_addr or "unknown"


def get_weak_client_ip():
    """
    Vulnerable behavior:
    This function blindly trusts X-Forwarded-For if present.

    This is intentionally weak so the attack engine can demonstrate bypass
    using --profile xff or --profile full.
    """
    xff = request.headers.get("X-Forwarded-For")

    if xff:
        return xff.split(",")[0].strip()

    return get_real_source_ip()


def get_strong_client_ip():
    """
    Safer behavior:
    Trust X-Forwarded-For only if the request came from a trusted reverse proxy.

    If the request comes directly from the attacker, ignore X-Forwarded-For.
    """
    real_ip = get_real_source_ip()
    xff = request.headers.get("X-Forwarded-For")

    if real_ip in TRUSTED_PROXY_IPS and xff:
        return xff.split(",")[0].strip()

    return real_ip


def is_valid_login(username, password):
    return USERS.get(username) == password


def add_failure(bucket_key, storage):
    storage[bucket_key].append(now_utc())


def count_recent_failures(bucket_key, storage):
    bucket = storage[bucket_key]
    clean_old_attempts(bucket)
    return len(bucket)


def weak_ip_rate_limited(client_ip):
    failures = count_recent_failures(client_ip, ip_failures)
    return failures >= IP_FAILURE_LIMIT


def weak_ua_rate_limited(user_agent):
    failures = count_recent_failures(user_agent, user_agent_failures)
    return failures >= UA_FAILURE_LIMIT


def strong_rate_limited(real_client_ip, username):
    ip_count = count_recent_failures(real_client_ip, ip_failures)
    username_count = count_recent_failures(username, username_failures)

    if username_count >= USERNAME_FAILURE_LIMIT:
        return True, "USERNAME_LIMIT_TRIGGERED"

    if ip_count >= REAL_IP_FAILURE_LIMIT:
        return True, "REAL_IP_LIMIT_TRIGGERED"

    return False, "NOT_LIMITED"


def progressive_delay(username):
    """
    Simple production-style mitigation:
    More failures against a username = slower responses.
    Keep small delays for demo.
    """
    count = count_recent_failures(username, username_failures)

    if count >= 4:
        time.sleep(2)
    elif count >= 2:
        time.sleep(1)


@app.route("/", methods=["GET"])
def home():
    html = """
    <h2>Local Credential Stuffing Lab</h2>
    <p>This app is intentionally vulnerable for local hackathon testing.</p>

    <h3>Login endpoint</h3>
    <code>POST /login?mode=none</code><br>
    <code>POST /login?mode=weak_ip</code><br>
    <code>POST /login?mode=weak_ua</code><br>
    <code>POST /login?mode=strong</code><br>

    <h3>Available modes</h3>
    <ul>
        <li><b>none</b>: no rate limit</li>
        <li><b>weak_ip</b>: vulnerable IP-based limiter that trusts X-Forwarded-For</li>
        <li><b>weak_ua</b>: naive User-Agent based limiter</li>
        <li><b>strong</b>: username limit + real source IP + safe header handling</li>
    </ul>

    <h3>Test login form</h3>
    <form method="POST" action="/login?mode=none">
        <input name="username" placeholder="username">
        <input name="password" placeholder="password" type="password">
        <button type="submit">Login</button>
    </form>

    <h3>Useful routes</h3>
    <a href="/logs">View logs</a><br>
    <a href="/reset">Reset counters</a>
    """
    return render_template_string(html)


@app.route("/login", methods=["POST"])
def login():
    """
    Login endpoint for attack engine.

    Expected form fields:
    - username
    - password

    Optional query parameter:
    - mode=none
    - mode=weak_ip
    - mode=weak_ua
    - mode=strong
    """

    mode = request.args.get("mode", "none").strip().lower()

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()

    user_agent = request.headers.get("User-Agent", "unknown")
    x_forwarded_for = request.headers.get("X-Forwarded-For", "not_present")
    real_remote_addr = get_real_source_ip()

    if mode == "weak_ip":
        source_ip_used = get_weak_client_ip()

        if weak_ip_rate_limited(source_ip_used):
            log_attempt(
                mode=mode,
                username=username,
                source_ip_used=source_ip_used,
                real_remote_addr=real_remote_addr,
                x_forwarded_for=x_forwarded_for,
                user_agent=user_agent,
                success=False,
                status="RATE_LIMITED",
                reason="WEAK_IP_LIMIT_TRIGGERED"
            )

            return jsonify({
                "status": "RATE_LIMITED",
                "reason": "WEAK_IP_LIMIT_TRIGGERED",
                "message": "Too many attempts from this IP."
            }), 429

    elif mode == "weak_ua":
        source_ip_used = real_remote_addr

        if weak_ua_rate_limited(user_agent):
            log_attempt(
                mode=mode,
                username=username,
                source_ip_used=source_ip_used,
                real_remote_addr=real_remote_addr,
                x_forwarded_for=x_forwarded_for,
                user_agent=user_agent,
                success=False,
                status="RATE_LIMITED",
                reason="WEAK_USER_AGENT_LIMIT_TRIGGERED"
            )

            return jsonify({
                "status": "RATE_LIMITED",
                "reason": "WEAK_USER_AGENT_LIMIT_TRIGGERED",
                "message": "Too many attempts from same browser identity."
            }), 429

    elif mode == "strong":
        source_ip_used = get_strong_client_ip()

        limited, reason = strong_rate_limited(source_ip_used, username)

        if limited:
            log_attempt(
                mode=mode,
                username=username,
                source_ip_used=source_ip_used,
                real_remote_addr=real_remote_addr,
                x_forwarded_for=x_forwarded_for,
                user_agent=user_agent,
                success=False,
                status="RATE_LIMITED",
                reason=reason
            )

            return jsonify({
                "status": "RATE_LIMITED",
                "reason": reason,
                "message": "Strong mitigation blocked this login attempt."
            }), 429

        progressive_delay(username)

    else:
        mode = "none"
        source_ip_used = real_remote_addr

    # -----------------------------
    # Credential check
    # -----------------------------
    if is_valid_login(username, password):
        log_attempt(
            mode=mode,
            username=username,
            source_ip_used=source_ip_used,
            real_remote_addr=real_remote_addr,
            x_forwarded_for=x_forwarded_for,
            user_agent=user_agent,
            success=True,
            status="LOGIN_SUCCESS",
            reason="VALID_CREDENTIALS"
        )

        return jsonify({
            "status": "LOGIN_SUCCESS",
            "message": f"Welcome {username}. Dashboard access granted.",
            "username": username,
            "role": "user"
        }), 200

    # -----------------------------
    # Failed login: update counters
    # -----------------------------
    if mode == "weak_ip":
        add_failure(source_ip_used, ip_failures)

    elif mode == "weak_ua":
        add_failure(user_agent, user_agent_failures)

    elif mode == "strong":
        add_failure(source_ip_used, ip_failures)
        add_failure(username, username_failures)

    log_attempt(
        mode=mode,
        username=username,
        source_ip_used=source_ip_used,
        real_remote_addr=real_remote_addr,
        x_forwarded_for=x_forwarded_for,
        user_agent=user_agent,
        success=False,
        status="LOGIN_FAILED",
        reason="INVALID_CREDENTIALS"
    )

    return jsonify({
        "status": "LOGIN_FAILED",
        "message": "Invalid username or password."
    }), 401


@app.route("/logs", methods=["GET"])
def logs():
    init_log_file()

    with open(LOG_FILE, "r", encoding="utf-8") as file:
        content = file.read()

    return f"<pre>{content}</pre>"


@app.route("/reset", methods=["GET"])
def reset():
    ip_failures.clear()
    username_failures.clear()
    user_agent_failures.clear()

    if os.path.exists(LOG_FILE):
        os.remove(LOG_FILE)

    init_log_file()

    return jsonify({
        "status": "RESET_DONE",
        "message": "Rate-limit counters and logs cleared."
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "message": "Credential stuffing lab target is running."
    })


if __name__ == "__main__":
    init_log_file()

    print("Starting local vulnerable Flask login app...")
    print("Home:  http://127.0.0.1:5000")
    print("Login: http://127.0.0.1:5000/login?mode=none")
    print("Modes: none, weak_ip, weak_ua, strong")

    app.run(host="127.0.0.1", port=5000, debug=True)