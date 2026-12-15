from uuid import uuid4
from flask import Flask, request, render_template, redirect, url_for, Response, session, flash
from flask_wtf.csrf import CSRFProtect
import csv
import re
import io
import json
import os
import smtplib
import requests
from email.message import EmailMessage
from dotenv import load_dotenv
from werkzeug.middleware.proxy_fix import ProxyFix
load_dotenv()

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
from ip_checker.validator import check_ip_format, get_ip_version,find_duplicate_ips
from ip_checker.database import (
    save_bulk_report,
    get_bulk_report,
    get_flagged_ips,
    get_all_records,
    update_flag,
    create_table,
    insert_ip,
    record_activity,
    get_activity_history,
    get_dashboard_stats,
    save_bulk_report,
    get_bulk_report,
    register_user,
    login_user,
    get_user_id,
    get_user_profile,
    create_password_reset_token,
    reset_password_with_token,
    can_request_password_reset,
    record_password_reset_request,
    is_account_locked,
    record_failed_login_attempt,
    reset_login_attempts
)

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
secret_key = os.getenv("FLASK_SECRET_KEY")
if not secret_key:
    raise RuntimeError("FLASK_SECRET_KEY must be set in the environment.")
if secret_key.lower() in (
    "replace-with-a-random-secret",
    "replace-with-a-secure-random-key",
    "test-only-flask-secret",
) or len(secret_key) < 32:
    startup_environment = os.getenv(
        "FLASK_ENV",
        os.getenv("ENVIRONMENT", "development")
    ).lower()
    if startup_environment in ("production", "prod"):
        raise RuntimeError(
            "FLASK_SECRET_KEY must be a secure value before production startup."
        )
app.secret_key = secret_key
csrf = CSRFProtect(app)

environment = os.getenv(
    "FLASK_ENV",
    os.getenv("ENVIRONMENT", "development")
).lower()
is_production = environment in ("production", "prod")
is_testing = os.getenv("FLASK_TESTING", "false").lower() in ("1", "true", "yes")

app.config.update(
    TESTING=is_testing,
    WTF_CSRF_ENABLED=not is_testing,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=is_production or os.getenv(
        "SESSION_COOKIE_SECURE", "false"
    ).lower() in ("1", "true", "yes"),
    MAX_CONTENT_LENGTH=int(os.getenv("MAX_CONTENT_LENGTH", str(5 * 1024 * 1024))),
)


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if is_production:
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )
    return response


@app.get("/health")
def health():
    return {"status": "ok"}, 200


def send_password_reset_email(email_address, reset_link):
    smtp_host = os.getenv("SMTP_HOST")
    smtp_port = int(os.getenv("SMTP_PORT", "587"))
    smtp_username = os.getenv("SMTP_USERNAME")
    smtp_password = os.getenv("SMTP_PASSWORD")
    from_address = os.getenv("SMTP_FROM")

    if not all((smtp_host, smtp_username, smtp_password, from_address)):
        app.logger.warning(
            "Password reset email is not configured; reset link was not sent."
        )
        return False

    message = EmailMessage()
    message["Subject"] = "Security IP Checker password reset"
    message["From"] = from_address
    message["To"] = email_address
    message.set_content(
        "A password reset was requested for your Security IP Checker account.\n\n"
        f"Use this link within 30 minutes:\n{reset_link}\n\n"
        "If you did not request this, ignore this email."
    )

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as smtp:
            smtp.ehlo()
            smtp.starttls()
            smtp.login(smtp_username, smtp_password)
            smtp.send_message(message)
        return True
    except (smtplib.SMTPException, OSError) as error:
        app.logger.error("Password reset email could not be sent: %s", error)
        return False

# Make sure both database tables exist
create_table()

def _log_api_request_failure(provider, error):
    status_code = getattr(getattr(error, "response", None), "status_code", None)
    if status_code == 429:
        app.logger.warning("%s rate limit exceeded (HTTP 429).", provider)
    elif status_code in (401, 403):
        app.logger.warning("%s authentication failed (HTTP %s).", provider, status_code)
    elif status_code is not None:
        app.logger.warning("%s request failed (HTTP %s).", provider, status_code)
    else:
        app.logger.warning(
            "%s request failed (%s).", provider, type(error).__name__
        )


def _api_display_value(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (str, int, float)):
        return value if not isinstance(value, str) or value.strip() else None
    return None


def check_ip_reputation(ip):
    if not isinstance(ABUSEIPDB_API_KEY, str) or not ABUSEIPDB_API_KEY.strip():
        app.logger.warning(
            "AbuseIPDB API key is not configured; skipping reputation lookup."
        )
        return None

    url = "https://api.abuseipdb.com/api/v2/check"

    headers = {
        "Key": ABUSEIPDB_API_KEY.strip(),
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": 30
    }

    try:
        response = requests.get(
            url,
            headers=headers,
            params=params,
            timeout=10
        )

        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict) or not isinstance(data.get("data"), dict):
            app.logger.warning("AbuseIPDB returned an unexpected response shape.")
            return None

        fields = (
            "abuseConfidenceScore",
            "countryCode",
            "isp",
            "totalReports",
            "numDistinctUsers",
        )
        normalized_data = {
            field: _api_display_value(data["data"].get(field))
            for field in fields
        }
        if not any(value is not None for value in normalized_data.values()):
            app.logger.warning("AbuseIPDB response contained no usable reputation fields.")
            return None
        reputation_data = dict(data["data"])
        reputation_data.update(normalized_data)
        return reputation_data

    except requests.Timeout:
        app.logger.warning("AbuseIPDB request timed out.")
        return None

    except ValueError:
        app.logger.warning("AbuseIPDB returned invalid JSON.")
        return None

    except requests.RequestException as error:
        _log_api_request_failure("AbuseIPDB", error)
        return None


def get_asn_info(ip):
    url = "https://api.notoolkit.com/v1/ip/" + ip
    try:
        response = requests.get(url, timeout=10)
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            app.logger.warning("NoToolkit returned an unexpected response shape.")
            return None

        asn_data = {
            "asn": _api_display_value(data.get("asn")),
            "org_name": _api_display_value(data.get("org_name")),
            "country": _api_display_value(data.get("country")),
        }
        if not any(value is not None for value in asn_data.values()):
            app.logger.warning("NoToolkit response contained no usable network fields.")
            return None
        return asn_data
    except requests.Timeout:
        app.logger.warning("NoToolkit request timed out.")
        return None
    except ValueError:
        app.logger.warning("NoToolkit returned invalid JSON.")
        return None
    except requests.RequestException as error:
        _log_api_request_failure("NoToolkit", error)
        return None

def process_ip(ip):
    cleaned_ip = check_ip_format(ip)
    user_id = session.get("user_id")

    if cleaned_ip == "Invalid IP format":
        record_activity(ip, "Invalid", user_id, "N/A")
        return "Invalid IP format"


    flagged_ips = get_flagged_ips(user_id)

    version = get_ip_version(cleaned_ip)
    version_name = f"IPv{version}"

    if cleaned_ip in flagged_ips:
        record_activity(cleaned_ip, "Flagged", user_id, version_name)
        return "Flagged IP"

    existing_records = get_all_records(user_id)
    existing_ips = {record[1] for record in existing_records}

    if cleaned_ip in existing_ips:
        record_activity(cleaned_ip, "Duplicate", user_id, version_name)
        return "Duplicate IP"

    insert_ip(cleaned_ip, user_id)
    record_activity(cleaned_ip, "Valid", user_id, version_name)

    return (
        f"IP: {cleaned_ip} is a valid IP address. "
        f"Version: {version_name}"
    )
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        if not username or not email or not password:
            flash("All fields are required.")
            return render_template("register.html", username=username, email=email)
        if len(username) < 3 or len(username) > 20:
            flash("Username must be between 3 and 20 characters.")
            return render_template("register.html", username=username, email=email)
        if not re.fullmatch(r"[A-Za-z0-9_]+", username):
            flash("Username can only contain letters, numbers and underscores.")
            return render_template("register.html", username=username, email=email)
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Please enter a valid email address.")
            return render_template("register.html", username=username, email=email)
        if len(password) < 8:
            flash("Password must be at least 8 characters long.")
            return render_template("register.html", username=username, email=email)

        if not re.search(r"[A-Z]", password):
            flash("Password must contain an uppercase letter.")
            return render_template("register.html", username=username, email=email)

        if not re.search(r"[a-z]", password):
            flash("Password must contain a lowercase letter.")
            return render_template("register.html", username=username, email=email)

        if not re.search(r"[0-9]", password):
            flash("Password must contain a number.")
            return render_template("register.html", username=username, email=email)

        if not re.search(r"[^A-Za-z0-9]", password):
            flash("Password must contain a special character.")
            return render_template("register.html", username=username, email=email)

        success = register_user(username, email, password)

        if success:
            flash("Account created successfully!")
            return redirect(url_for("register"))

        flash("Username or email already exists.")
        return redirect(url_for("register"))

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user_id = get_user_id(username)

        # Check account lock only if the user exists
        if user_id is not None and is_account_locked(user_id):
            flash("Account is locked due to multiple failed login attempts.")
            return render_template("login.html")

        success = login_user(username, password)

        if success:
            reset_login_attempts(user_id)

            session["username"] = username
            session["user_id"] = user_id

            flash("Login successful!")
            return redirect(url_for("hello"))

        # Record failures only for registered users
        if user_id is not None:
            record_failed_login_attempt(user_id)

        flash("Invalid username or password.")

    return render_template("login.html")
@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():

    if request.method == "POST":
        email = request.form.get("email", "").strip()

        if can_request_password_reset(email):

            # Record every request, even for unknown emails
            record_password_reset_request(email)

            token = create_password_reset_token(email)

            if token:
                reset_path = url_for("reset_password", token=token)
                app_base_url = os.getenv("APP_BASE_URL", "").strip()
                reset_link = (
                    f"{app_base_url.rstrip('/')}{reset_path}"
                    if app_base_url
                    else url_for("reset_password", token=token, _external=True)
                )
                sent = send_password_reset_email(email, reset_link)
                if is_production and not sent:
                    app.logger.warning(
                        "Password reset was requested but delivery is unavailable."
                    )

        flash(
            "If an account exists with that email, "
            "reset instructions will be provided."
        )

        return redirect(url_for("forgot_password"))

    return render_template("forgot_password.html")
@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):

    if request.method == "POST":
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if password != confirm_password:
            flash("Passwords do not match.")
            return render_template("reset_password.html", token=token)

        if len(password) < 8:
            flash("Password must be at least 8 characters long.")
            return render_template("reset_password.html", token=token)

        if not re.search(r"[A-Z]", password):
            flash("Password must contain an uppercase letter.")
            return render_template("reset_password.html", token=token)

        if not re.search(r"[a-z]", password):
            flash("Password must contain a lowercase letter.")
            return render_template("reset_password.html", token=token)

        if not re.search(r"[0-9]", password):
            flash("Password must contain a number.")
            return render_template("reset_password.html", token=token)

        if not re.search(r"[^A-Za-z0-9]", password):
            flash("Password must contain a special character.")
            return render_template("reset_password.html", token=token)

        success = reset_password_with_token(token, password)

        if success:
            flash("Password reset successfully. Please log in.")
            return redirect(url_for("login"))

        flash("This reset link is invalid, expired, or already used.")
        return redirect(url_for("forgot_password"))

    return render_template("reset_password.html", token=token)
@app.route("/profile")
def profile():
    if "user_id" not in session:
        return redirect(url_for("login"))

    user_id = session["user_id"]
    user = get_user_profile(user_id)

    if user is None:
        return redirect(url_for("login"))

    return render_template("profile.html", user=user)
@app.route("/logout", methods=["POST"])
def logout():

    session.pop("username", None)
    session.pop("user_id", None)

    flash("You have been logged out successfully.")

    return redirect(url_for("login"))

@app.route("/", methods=["GET", "POST"])
def hello():
    if "user_id" not in session:
        return redirect(url_for("login"))

    user_id = session["user_id"]

    ip = ""
    result = None
    reputation_data = None
    asn_data = None
    reputation_unavailable = False
    asn_unavailable = False
    bulk_results = []
    report_id = None
    user_id = session.get("user_id")

    if request.method == "POST":
        if request.form.get("ip"):
            ip = request.form.get("ip").strip()
            result = process_ip(ip)
            asn_data = None

            cleaned_ip = check_ip_format(ip)
            if cleaned_ip != "Invalid IP format":
                asn_data = get_asn_info(cleaned_ip)
                reputation_data = check_ip_reputation(cleaned_ip)
                asn_unavailable = asn_data is None
                reputation_unavailable = reputation_data is None

            session["single_ip_result"] = {
                "ip": ip,
                "result": result,
                "reputation_data": reputation_data,
                "asn_data": asn_data,
                "reputation_unavailable": reputation_unavailable,
                "asn_unavailable": asn_unavailable,
            }
            return redirect(url_for("hello"))
        else:
            bulk_text = request.form.get("ips", "").strip()
            ip_list = bulk_text.split()

            uploaded_file = request.files.get("ip_file")
            if uploaded_file and uploaded_file.filename:
                file_extension = uploaded_file.filename.rsplit(".", 1)[-1].lower()
                if file_extension == "csv":
                    stream = io.StringIO(uploaded_file.stream.read().decode("utf-8"))
                    csv_reader = csv.reader(stream)
                    ip_list.extend([row[0] for row in csv_reader if row])
                elif file_extension == "txt":
                    stream = io.StringIO(uploaded_file.stream.read().decode("utf-8"))
                    ip_list.extend([line.strip() for line in stream.readlines() if line.strip()])
                else:
                    result = "Unsupported file format. Please upload a .txt or .csv file."


            cleaned_ips = [
                check_ip_format(ip)
                for ip in ip_list
            ]

            duplicate_candidates = set(find_duplicate_ips(
                ip for ip in cleaned_ips
                if ip != "Invalid IP format"
            ))

            flagged_ips = set(get_flagged_ips(user_id))

            seen_valid_ips = set()
            seen_invalid_ips = set()

            for bulk_ip in ip_list:
                cleaned_ip = check_ip_format(bulk_ip)
                status = ""
                details = ""

                if cleaned_ip == "Invalid IP format":
                    if bulk_ip in duplicate_candidates and bulk_ip in seen_invalid_ips:
                        record_activity(bulk_ip, "Invalid", user_id, "N/A")
                        result = "Repeated invalid input"
                        status = "Invalid"
                        details = "Repeated invalid input"
                    else:
                        seen_invalid_ips.add(bulk_ip)
                        result = process_ip(bulk_ip)
                        status = "Invalid"
                        details = "Invalid IP format"

                    bulk_results.append({"ip": bulk_ip, "status": status, "details": details})

                else:
                    seen_valid_ips.add(cleaned_ip)
                    version = get_ip_version(cleaned_ip)
                    version_name = f"IPv{version}"

                    if cleaned_ip in flagged_ips:
                        record_activity(cleaned_ip, "Flagged", user_id, version_name)
                        result = "Flagged IP"
                        status = "Flagged"
                        details = "IP is on the flagged list"

                    elif cleaned_ip in duplicate_candidates:
                        record_activity(cleaned_ip, "Duplicate", user_id, version_name)
                        result = "Duplicate IP"
                        status = "Duplicate"
                        details = "Duplicate IP"

                    else:
                        insert_ip(cleaned_ip, user_id)
                        record_activity(cleaned_ip, "Valid", user_id, version_name)
                        result = (
                            f"IP: {cleaned_ip} is a valid IP address. "
                            f"Version: {version_name}"
                        )
                        status = "Valid"
                        details = version_name

                    bulk_results.append({
                        "ip": bulk_ip,
                        "status": status,
                        "details": details
                    })

    if request.method == "GET":
        single_ip_result = session.pop("single_ip_result", None)
        if single_ip_result:
            ip = single_ip_result["ip"]
            result = single_ip_result["result"]
            reputation_data = single_ip_result.get("reputation_data")
            asn_data = single_ip_result.get("asn_data")
            reputation_unavailable = single_ip_result.get(
                "reputation_unavailable", False
            )
            asn_unavailable = single_ip_result.get("asn_unavailable", False)
        report_id = session.get("report_id")

    if report_id:
        saved_results = get_bulk_report(report_id, user_id)
        bulk_results = [
            {
                "ip": row[0],
                "status": row[1],
                "details": row[2]
            }
            for row in saved_results
        ]

    selected_filter = request.args.get("filter", "All")
    selected_sort = request.args.get("sort", "newest")

    if selected_filter not in ("All", "Valid", "Invalid", "Duplicate", "Flagged"):
        selected_filter = "All"

    if selected_filter == "All":
        history = get_activity_history(
            user_id,
            sort_order=selected_sort
        )
    else:
        history = get_activity_history(
            user_id,
            selected_filter,
            sort_order=selected_sort
        )

    # ===== PAGINATION =====
    per_page = 10
    page = request.args.get("page", 1, type=int)
    total_records = len(history)
    total_pages = max(1, (total_records + per_page - 1) // per_page)
    page = max(1, min(page, total_pages))
    start = (page - 1) * per_page
    history = history[start:start + per_page]

    stats = get_dashboard_stats(user_id)
    records = get_all_records(user_id)
    flagged_records = get_flagged_ips(user_id)

    if bulk_results:
        total_ips = len(bulk_results)
        valid_ips = sum(1 for item in bulk_results if item["status"] == "Valid")
        invalid_ips = sum(1 for item in bulk_results if item["status"] == "Invalid")
        duplicate_ips = sum(1 for item in bulk_results if item["status"] == "Duplicate")
        flagged_ips = sum(1 for item in bulk_results if item["status"] == "Flagged")

    if request.method == "POST" and not request.form.get("ip"):
        report_id = str(uuid4())
        save_bulk_report(report_id, bulk_results, user_id)
        session["report_id"] = report_id

    return render_template(
        "index.html",
        result=result,
        bulk_results=bulk_results,
        total_ips=total_ips if bulk_results else 0,
        valid_ips=valid_ips if bulk_results else 0,
        invalid_ips=invalid_ips if bulk_results else 0,
        duplicate_ips=duplicate_ips if bulk_results else 0,
        flagged_ips=flagged_ips if bulk_results else 0,
        entered_ip=ip,
        history=history,
        total_pages=total_pages,
        current_page=page,
        stats=stats,
        records=records,
        reputation_data=reputation_data,
        asn_data=asn_data,
        reputation_unavailable=reputation_unavailable,
        asn_unavailable=asn_unavailable,
        flagged_records=flagged_records,
        selected_filter=selected_filter,
        selected_sort=selected_sort
    )

@app.route("/export-csv")
def export_csv():
    if "user_id" not in session:
        return redirect(url_for("login"))

    user_id = session["user_id"]
    report_id = session.get("report_id")

    if not report_id:
        return "No bulk report available."

    results = get_bulk_report(report_id, user_id)

    if not results:
        return "No results found for the report.", 404
    total_ips = len(results)

    valid_ips = sum(1 for row in results if row[1] == "Valid")
    invalid_ips = sum(1 for row in results if row[1] == "Invalid")
    duplicate_ips = sum(1 for row in results if row[1] == "Duplicate")
    flagged_ips = sum(1 for row in results if row[1] == "Flagged")

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow(["Report ID", report_id])
    writer.writerow(["Total IPs", total_ips])
    writer.writerow(["Valid IPs", valid_ips])
    writer.writerow(["Invalid IPs", invalid_ips])
    writer.writerow(["Duplicate IPs", duplicate_ips])
    writer.writerow(["Flagged IPs", flagged_ips])

    writer.writerow([])

    writer.writerow(["IP Address", "Status", "Details"])

    writer.writerows(results)

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=ip_report.csv"
        }
    )

@app.route("/export-json")
def export_json():
    if "user_id" not in session:
        return redirect(url_for("login"))
    
    user_id = session["user_id"]
    report_id = session.get("report_id")

    if not report_id:
        return "No bulk report available."

    results = get_bulk_report(report_id, user_id)

    if not results:
        return "No results found for the report.", 404

    report_data = {
    "report_id": report_id,

    "summary": {
        "total_ips": len(results),
        "valid_ips": sum(1 for row in results if row[1] == "Valid"),
        "invalid_ips": sum(1 for row in results if row[1] == "Invalid"),
        "duplicate_ips": sum(1 for row in results if row[1] == "Duplicate"),
        "flagged_ips": sum(1 for row in results if row[1] == "Flagged")
    },

    "results": [
        {
            "ip_address": row[0],
            "status": row[1],
            "details": row[2]
        }
        for row in results
    ]
}

    return Response(
        json.dumps(report_data, indent=4),
        mimetype="application/json",
        headers={
            "Content-Disposition": "attachment; filename=ip_report.json"
        }
    )
@app.route("/flagged", methods=["GET", "POST"])
def flagged():
    if "user_id" not in session:
        return redirect(url_for("login"))

    user_id = session["user_id"]
    if request.method == "POST":
        ip = request.form.get("ip", "").strip()
        flag_value = request.form.get("flagged", type=int)

        if ip and flag_value in (0, 1):
            update_flag(ip, flag_value, user_id)

            if flag_value == 1:
                record_activity(ip, "Flagged", user_id)
            else:
                record_activity(ip, "Unflagged", user_id)

        return redirect(url_for("flagged"))

    records = get_all_records(user_id)
    flagged_records = get_flagged_ips(user_id)
    
    return render_template(
        "flagged.html",
        records=records,
        flagged_records=flagged_records,
        bulk_results=[]
    )

@app.route("/check")
def check():
    if "user_id" not in session:
        return redirect(url_for("login"))

    ip = request.args.get("ip", "").strip()

    if not ip:
        return "No IP provided. Please provide an IP address to check."

    return process_ip(ip)

if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))
    app.run(
        host=host,
        port=port,
        debug=is_production is False and os.getenv(
            "FLASK_DEBUG", "false"
        ).lower() in ("1", "true", "yes")
    )