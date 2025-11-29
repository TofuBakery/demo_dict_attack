from flask import Flask, request, render_template_string, jsonify, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
import time
import random

app = Flask(__name__)
app.secret_key = "secret_key_demo_only"

# =================== CẤU HÌNH (CONFIGURATION) ===================

# DANH SÁCH USER
USERS = {
    "alice": generate_password_hash("3JQKA2"),             # Pass yếu
    "rabbit": generate_password_hash("iminyourhouse321"),  # Pass thường
    "goldship": generate_password_hash("trainer67"),       # Có MFA
    "admin_backup": generate_password_hash("X!7a9$kPq2"),  # HONEYTOKEN
}
HONEYTOKENS = {"admin_backup"}

# MFA
MFA_ENABLED = True
MFA_CODES = { "alice": "5755", "goldship": "0001" }

# RATE LIMIT & CAPTCHA
IP_FAILED = {}
USER_FAILED = {}
WINDOW_SECONDS = 60
CAPTCHA_THRESHOLD = 3
BLOCK_THRESHOLD = 10

# POLICY
PASSWORD_MIN_LENGTH = 8
COMMON_PASSWORDS = {"password", "123456", "admin", "welcome"}

# =================== HÀM HỖ TRỢ ===================
def _update_counter(counter, key, now):
    data = counter.get(key)
    if not data or now - data[1] > WINDOW_SECONDS:
        counter[key] = [1, now]
    else:
        data[0] += 1

def _get_count(counter, key, now):
    data = counter.get(key)
    if not data: return 0
    count, first_ts = data
    if now - first_ts > WINDOW_SECONDS: return 0
    return count

def register_fail(username, ip, now):
    _update_counter(IP_FAILED, ip, now)
    _update_counter(USER_FAILED, username, now)

def check_policy(pwd):
    if len(pwd) < PASSWORD_MIN_LENGTH: return False, f"Length < {PASSWORD_MIN_LENGTH}"
    if pwd.lower() in COMMON_PASSWORDS: return False, "Common password"
    return True, "OK"

# =================== GIAO DIỆN HTML (TEMPLATE) ===================

# 1. GIAO DIỆN LOGIN (Giống BK-LMS)
LOGIN_TEMPLATE = """
<!DOCTYPE html>
<html dir="ltr" lang="en">
<head>
    <title>Log in to the site | BK-LMS Demo</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" type="text/css" href="https://lms.hcmut.edu.vn/theme/yui_combo.php?rollup/3.18.1/yui-moodlesimple-min.css" />
    <link rel="stylesheet" type="text/css" href="https://lms.hcmut.edu.vn/theme/styles.php/academi/1761124161_1/all" />
    
    <style>
        body { background-color: #f2f2f2; }
        .login-wrapper { margin-top: 30px; }
        .login-container { max-width: 500px; margin: 0 auto; background: white; padding: 30px; border-radius: 5px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }
        .login-logo { text-align: center; margin-bottom: 20px; }
        .captcha-box { background-color: #fff3cd; border: 1px solid #ffeeba; padding: 10px; margin-bottom: 15px; border-radius: 4px; }
        .alert-danger { color: #721c24; background-color: #f8d7da; border-color: #f5c6cb; padding: 10px; border-radius: 4px; margin-top: 10px;}
        .alert-blocked { font-size: 1.2em; font-weight: bold; text-align: center; color: red; }
    </style>
</head>

<body class="format-site path-login yui-skin-sam yui3-skin-sam lms-hcmut-edu-vn">
<div id="page-wrapper">
    <div id="page" class="container-fluid mt-0">
        <div id="page-content" class="row">
            <div id="region-main-box" class="col-12">
                <section id="region-main" class="col-12 h-100">
                    <div class="login-wrapper">
                        <div class="login-container">
                            <div role="main">
                                <div class="loginform">
                                    <div id="loginlogo" class="login-logo">
                                        <img src="https://lms.hcmut.edu.vn/pluginfile.php/3/core_admin/logo/0x200/1761124161/logoBK.png" class="img-fluid" alt="BK-LMS"/>
                                    </div>
                                    
                                    <h2 class="login-heading text-center" style="margin-bottom: 20px; font-size: 1.5rem;">Log in to your account</h2>

                                    {% if message %}
                                        <div class="alert-danger {{ 'alert-blocked' if 'BLOCKED' in message }}">
                                            {{ message | safe }}
                                        </div>
                                    {% endif %}

                                    {% if not blocked %}
                                    <form action="/login" method="post" id="login">
                                        <div class="form-group">
                                            <label for="username" class="sr-only">Username</label>
                                            <input type="text" name="username" id="username" class="form-control form-control-lg" placeholder="Username" autocomplete="username" required>
                                        </div>
                                        
                                        <div class="form-group">
                                            <label for="password" class="sr-only">Password</label>
                                            <input type="password" name="password" id="password" class="form-control form-control-lg" placeholder="Password" autocomplete="current-password" required>
                                        </div>

                                        {% if show_captcha %}
                                            <div class="captcha-box">
                                                <label style="font-weight:bold; color: #856404;">⚠️ Security Check Required</label>
                                                <p style="margin-bottom:5px">Please solve: <b>{{ captcha_q }}</b></p>
                                                <input type="text" name="captcha_ans" class="form-control" placeholder="Enter answer" autocomplete="off">
                                            </div>
                                        {% endif %}

                                        <div class="form-group">
                                            <input type="text" name="mfa_code" class="form-control" placeholder="MFA Code (if required)" autocomplete="off">
                                        </div>
                                        
                                        <button class="btn btn-primary btn-lg btn-block" type="submit">Log in</button>
                                    </form>
                                    {% endif %}
                                    
                                    <div class="login-divider"></div>
                                    <div class="text-center mt-3">
                                        <p><small>Dictionary Attack Defense Demo</small></p>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>
                </section>
            </div>
        </div>
    </div>
</div>
</body>
</html>
"""

# 2. GIAO DIỆN DASHBOARD (Sau khi đăng nhập thành công)
DASHBOARD_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Dashboard | BK-LMS</title>
    <link rel="stylesheet" type="text/css" href="https://lms.hcmut.edu.vn/theme/yui_combo.php?rollup/3.18.1/yui-moodlesimple-min.css" />
    <link rel="stylesheet" type="text/css" href="https://lms.hcmut.edu.vn/theme/styles.php/academi/1761124161_1/all" />
</head>
<body style="background-color: #f4f4f4;">

    <nav class="navbar navbar-light bg-white fixed-top navbar-expand" style="box-shadow: 0 2px 4px rgba(0,0,0,.08); padding: 10px 20px;">
        <div class="container-fluid">
            <a href="#" class="navbar-brand">
                <img src="https://lms.hcmut.edu.vn/pluginfile.php/3/core_admin/logo/0x200/1761124161/logoBK.png" alt="BK-LMS" height="35">
            </a>
            <div class="ml-auto">
                <span style="font-weight: bold; margin-right: 15px;">Xin chào, {{ username }}</span>
                <a href="/logout" class="btn btn-danger btn-sm">Log out</a>
            </div>
        </div>
    </nav>

    <div class="container" style="margin-top: 100px;">
        <div class="card">
            <div class="card-body">
                <div class="alert alert-success">
                    <h4 class="alert-heading">Login Successful!</h4>
                    <p>Chào mừng bạn đã đăng nhập thành công vào hệ thống mô phỏng.</p>
                </div>
                <hr>
                <h5>Các khóa học của tôi (My Courses):</h5>
                <div class="row mt-3">
                    <div class="col-md-4">
                        <div class="card mb-3">
                            <div class="card-body">
                                <h5 class="card-title text-primary">Mật mã & An ning mạng</h5>
                                <p class="card-text">CO3069 - HK251</p>
                            </div>
                        </div>
                    </div>
                    <div class="col-md-4">
                        <div class="card mb-3">
                            <div class="card-body">
                                <h5 class="card-title text-primary">Mạng máy tính</h5>
                                <p class="card-text">CO3093 - HK251</p>
                            </div>
                        </div>
                    </div>
                    <div class="col-md-4">
                        <div class="card mb-3">
                            <div class="card-body">
                                <h5 class="card-title text-primary">Học máy</h5>
                                <p class="card-text">CO3117 - HK251</p>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</body>
</html>
"""

# =================== ROUTES ===================

@app.route("/", methods=["GET"])
def index():
    return redirect(url_for('login'))

@app.route("/login", methods=["GET", "POST"])
def login():
    client_ip = request.remote_addr or "unknown"
    message = ""
    now = time.time()
    
    # 1. RATE LIMITING CHECK
    fail_count = _get_count(IP_FAILED, client_ip, now)
    
    if fail_count >= BLOCK_THRESHOLD:
        print(f"[!!!] CRITICAL ALERT: IP {client_ip} BLOCKED due to excessive failures ({fail_count}).")
        return render_template_string(LOGIN_TEMPLATE, message="⛔ IP BLOCKED: Too many attempts. Try again later.", show_captcha=False, blocked=True), 429

    # 2. CAPTCHA LOGIC
    show_captcha = (fail_count >= CAPTCHA_THRESHOLD)
    if show_captcha and request.method == "GET":
        print(f"[*] WARNING: IP {client_ip} triggered CAPTCHA check (failures: {fail_count}).")

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        mfa_code = request.form.get("mfa_code", "").strip()
        captcha_ans = request.form.get("captcha_ans", "").strip()

        # Check CAPTCHA answer
        if show_captcha:
            correct_ans = session.get("captcha_answer")
            if not correct_ans or captcha_ans != str(correct_ans):
                register_fail(username, client_ip, now)
                print(f"[-] IP {client_ip} FAILED the CAPTCHA.")
                
                a, b = random.randint(1, 10), random.randint(1, 10)
                session["captcha_answer"] = a + b
                return render_template_string(LOGIN_TEMPLATE, message="Wrong CAPTCHA!", show_captcha=True, captcha_q=f"{a} + {b}"), 200

        # Check LOGIN
        if username in USERS and check_password_hash(USERS[username], password):
            # Check MFA
            if MFA_ENABLED and username in MFA_CODES:
                if mfa_code != MFA_CODES[username]:
                    register_fail(username, client_ip, now)
                    return render_template_string(LOGIN_TEMPLATE, message="Invalid MFA code.", show_captcha=show_captcha), 401

            # Honeytoken Check
            if username in HONEYTOKENS:
                 print(f"[!!!] HONEYTOKEN ALERT: Login on bait account '{username}' from {client_ip}")

            # SUCCESS -> Reset & Redirect to Dashboard
            IP_FAILED.pop(client_ip, None)
            session.pop("captcha_answer", None)
            
            # Render trang Dashboard thay vì chỉ hiện chữ
            return render_template_string(DASHBOARD_TEMPLATE, username=username)
        
        else:
            # Failed Login
            register_fail(username, client_ip, now)
            message = "Invalid Username or Password."
            
            next_captcha_q = ""
            if _get_count(IP_FAILED, client_ip, now) >= CAPTCHA_THRESHOLD:
                show_captcha = True
                a, b = random.randint(1, 10), random.randint(1, 10)
                session["captcha_answer"] = a + b
                next_captcha_q = f"{a} + {b}"
                
            return render_template_string(LOGIN_TEMPLATE, message=message, show_captcha=show_captcha, captcha_q=next_captcha_q), 401

    # GET Request
    captcha_text = ""
    if show_captcha:
        a, b = random.randint(1, 10), random.randint(1, 10)
        session["captcha_answer"] = a + b
        captcha_text = f"{a} + {b}"

    return render_template_string(LOGIN_TEMPLATE, message=message, show_captcha=show_captcha, captcha_q=captcha_text)

@app.route("/logout")
def logout():
    return redirect(url_for('login'))

@app.route("/policy_check")
def policy_check():
    pwd = request.args.get("pwd", "")
    ok, reason = check_policy(pwd)
    return jsonify({"password": pwd, "ok": ok, "reason": reason, "min_length": PASSWORD_MIN_LENGTH})

# =================== MAIN ===================
if __name__ == "__main__":
    print("\n" + "="*60)
    print(">>> SYSTEM STARTUP: AUDITING PASSWORD POLICIES...")
    DEMO_CREDENTIALS = [
        ("alice", "3JQKA2"), ("rabbit", "iminyourhouse321"),
        ("goldship", "trainer67"), ("admin_backup", "X!7a9$kPq2")
    ]
    for user, raw_pass in DEMO_CREDENTIALS:
        if len(raw_pass) < PASSWORD_MIN_LENGTH:
             print(f"[WARN] User '{user}' violates policy: Password length {len(raw_pass)} < {PASSWORD_MIN_LENGTH}.")

    print("\n" + "="*60)
    print(f"{'USERNAME':<15} | {'PASSWORD (DEMO)':<20} | {'MFA CODE'}")
    print("-" * 60)
    for user, raw_pass in DEMO_CREDENTIALS:
        mfa = MFA_CODES.get(user, "N/A")
        if user in HONEYTOKENS: mfa = "HONEYTOKEN (ALERT!)"
        print(f"{user:<15} | {raw_pass:<20} | {mfa}")
    print("="*60 + "\n")
    
    print(">>> BK-LMS FAKE SERVER RUNNING ON PORT 5000...")
    app.run(host="127.0.0.1", port=5000, debug=True)