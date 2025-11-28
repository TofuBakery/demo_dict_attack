from flask import Flask, request, render_template_string, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
import time
import random

app = Flask(__name__)

# =================== CONFIG ===================

# Enable/disable MFA for the demo
MFA_ENABLED = True

# Demo users in the system:
#   - alice: has MFA (random 4-digit code each run)
#   - rabbit: password-only (no MFA)
#   - goldship: has MFA with FIXED code "0001"
USERS = {
    "alice": generate_password_hash("3JQKA2"),
    "rabbit": generate_password_hash("iminyourhouse321"),
    "goldship": generate_password_hash("trainer67"),
}


def generate_mfa_code(num_digits: int = 4) -> str:
    """
    Generate a random numeric MFA code with `num_digits` digits.
    Example: num_digits = 4 -> "0001" .. "9999"
    """
    upper = 10 ** num_digits - 1
    code_int = random.randint(1, upper)  # we skip 0000 and start from 0001
    return f"{code_int:0{num_digits}d}"


# MFA codes (4 digits) for MFA-protected users.
# - alice: random code each time the server starts
# - goldship: fixed code "0001" (for demo / lab)
MFA_CODES = {
    "alice": generate_mfa_code(4),
    "goldship": "0001",
}

# Global counters for failed logins:
#   - IP_FAILED:   failures per IP
#   - USER_FAILED: failures per username
IP_FAILED = {}
USER_FAILED = {}

MAX_IP_ATTEMPTS = 1000        # Max failures per IP in WINDOW_SECONDS
MAX_USER_ATTEMPTS = 500       # Max failures per username in WINDOW_SECONDS
WINDOW_SECONDS = 60         # Time window to count failures (seconds)

# Simple HTML login page for the demo
LOGIN_PAGE = """
<!doctype html>
<title>Demo Login (with MFA)</title>
<h2>Dictionary Attack Demo - Login + MFA</h2>
<p>
  alice: password + MFA (4 digits, random each run)<br>
  rabbit: password-only (no MFA)<br>
  goldship: password + MFA (fixed "0001")
</p>
<form method="post">
  Username: <input name="username"><br>
  Password: <input name="password" type="password"><br>
  MFA code (4 digits): <input name="mfa_code"><br>
  <input type="submit" value="Login">
</form>
<p>{{ message }}</p>
"""


def _update_counter(counter, key, now):
    """
    Increase the counter for `key` (IP or username).
    If the 60-second window has expired, reset the counter.
    """
    data = counter.get(key)
    if not data or now - data[1] > WINDOW_SECONDS:
        # No data yet or window expired -> start from 1
        counter[key] = [1, now]
    else:
        # Still within the window -> increment the count
        data[0] += 1  # data = [count, first_timestamp]


def _get_count(counter, key, now):
    """
    Get the current count for `key` within the active window.
    If the window expired, remove the entry and return 0.
    """
    data = counter.get(key)
    if not data:
        return 0
    count, first_ts = data
    if now - first_ts > WINDOW_SECONDS:
        # Window expired -> reset
        counter.pop(key, None)
        return 0
    return count


def is_blocked(username: str, ip: str, now: float | None = None) -> bool:
    """
    Return True if either the IP or the username has exceeded the threshold.
    """
    if now is None:
        now = time.time()
    ip_count = _get_count(IP_FAILED, ip, now)
    user_count = _get_count(USER_FAILED, username, now)
    return ip_count >= MAX_IP_ATTEMPTS or user_count >= MAX_USER_ATTEMPTS


def register_fail(username: str, ip: str, now: float | None = None) -> None:
    """
    Record one failed login attempt for this IP and username.
    """
    if now is None:
        now = time.time()
    _update_counter(IP_FAILED, ip, now)
    _update_counter(USER_FAILED, username, now)


@app.route("/login", methods=["GET", "POST"])
def login():
    client_ip = request.remote_addr or "unknown"
    message = ""

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        mfa_code = request.form.get("mfa_code", "").strip()
        now = time.time()

        # 1) Check if the IP or username has been blocked (too many failures)
        if is_blocked(username, client_ip, now):
            message = (
                f"Too many failed attempts for user '{username}' "
                f"or from IP {client_ip}. Try again later."
            )
            # 429: Too Many Requests -> rate limiting / lockout
            return render_template_string(LOGIN_PAGE, message=message), 429

        # 2) Check username + password
        if username in USERS and check_password_hash(USERS[username], password):
            # If MFA is enabled and this user has an MFA code, verify it
            if MFA_ENABLED and username in MFA_CODES:
                expected_code = MFA_CODES.get(username, "")
                if mfa_code != expected_code:
                    # Wrong or missing MFA -> also count as failure
                    register_fail(username, client_ip, now)
                    message = "Invalid MFA code."
                    return render_template_string(LOGIN_PAGE, message=message), 401

            # Password correct and MFA either not required or correct -> success
            IP_FAILED.pop(client_ip, None)
            USER_FAILED.pop(username, None)
            message = "Login successful!"
            return render_template_string(LOGIN_PAGE, message=message)
        else:
            # Wrong username or password -> record failure
            register_fail(username, client_ip, now)
            message = "Invalid username or password."
            # 401: Unauthorized
            return render_template_string(LOGIN_PAGE, message=message), 401

    # For GET /login -> just render the login form
    return render_template_string(LOGIN_PAGE, message=message)


@app.route("/status")
def status():
    """
    Simple JSON endpoint to inspect the failure counters (for debugging/demo).
    """
    return jsonify({
        "IP_FAILED": IP_FAILED,
        "USER_FAILED": USER_FAILED,
        "MAX_IP_ATTEMPTS": MAX_IP_ATTEMPTS,
        "MAX_USER_ATTEMPTS": MAX_USER_ATTEMPTS,
        "WINDOW_SECONDS": WINDOW_SECONDS,
        "MFA_ENABLED": MFA_ENABLED,
        "USERS": list(USERS.keys()),
        "MFA_USERS": list(MFA_CODES.keys()),
    })


if __name__ == "__main__":
    # Only for local demo!
    print(">>> alice password   = 3JQKA2 (MFA: random 4-digit)")
    print(">>> rabbit password  = iminyourhouse321 (no MFA)")
    print(">>> goldship password= trainer67 (MFA: 0001)")
    print(">>> MFA demo code for alice    is:", MFA_CODES["alice"])
    print(">>> MFA demo code for goldship is:", MFA_CODES["goldship"])
    app.run(host="127.0.0.1", port=5000, debug=True)


