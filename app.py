from flask import Flask, request, render_template, redirect, url_for
import csv
import io
from ip_checker.validator import check_ip_format, get_ip_version,find_duplicate_ips
from ip_checker.database import (
    get_flagged_ips,
    get_all_records,
    update_flag,
    create_table,
    insert_ip,
    record_activity,
    get_activity_history,
    get_dashboard_stats
)

app = Flask(__name__)

# Make sure both database tables exist
create_table()


def process_ip(ip):
    cleaned_ip = check_ip_format(ip)

    if cleaned_ip == "Invalid IP format":
        record_activity(ip, "Invalid", "N/A")
        return "Invalid IP format"

    version = get_ip_version(cleaned_ip)
    version_name = f"IPv{version}"

    # Save the valid IP in the unique IP records table
    insert_ip(cleaned_ip)

    # Save every checking attempt in activity history
    record_activity(cleaned_ip, "Valid", version_name)

    return (
        f"IP: {cleaned_ip} is a valid IP address. "
        f"Version: {version_name}"
    )


@app.route("/", methods=["GET", "POST"])
def hello():
    ip = ""
    result = None
    bulk_results = []

    if request.method == "POST":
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

        duplicate_candidates = set(find_duplicate_ips(ip_list))

        flagged_ips = set(get_flagged_ips())

        seen_valid_ips = set()
        seen_invalid_ips = set()

        for bulk_ip in ip_list:
            cleaned_ip = check_ip_format(bulk_ip)
            status = ""
            details = ""

            if cleaned_ip == "Invalid IP format":
                if bulk_ip in duplicate_candidates and bulk_ip in seen_invalid_ips:
                    record_activity(bulk_ip, "Invalid", "N/A")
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
                if cleaned_ip in duplicate_candidates and cleaned_ip in seen_valid_ips:
                    version = get_ip_version(cleaned_ip)
                    version_name = f"IPv{version}"

                    record_activity(cleaned_ip, "Duplicate", version_name)
                    result = "Duplicate IP"
                    status = "Duplicate"
                    details = "Duplicate IP"
                else:
                    seen_valid_ips.add(cleaned_ip)
                    version = get_ip_version(cleaned_ip)
                    version_name = f"IPv{version}"

                    if cleaned_ip in flagged_ips:
                        record_activity(cleaned_ip, "Flagged", version_name)
                        result = "Flagged IP"
                        status = "Flagged"
                        details = "IP is on the flagged list"
                    else:
                        result = process_ip(cleaned_ip)
                        status = "Valid"
                        details = version_name

                bulk_results.append({"ip": bulk_ip, "status": status, "details": details})
    else:
        ip = request.args.get("ip", "").strip()

    if ip:
        result = process_ip(ip)

    selected_filter = request.args.get("filter", "All")

    if selected_filter not in ("All", "Valid", "Invalid"):
        selected_filter = "All"

    if selected_filter == "All":
        history = get_activity_history()
    else:
        history = get_activity_history(selected_filter)

    stats = get_dashboard_stats()
    records = get_all_records()
    flagged_records = get_flagged_ips()

    return render_template(
        "index.html",
        result=result,
        bulk_results=bulk_results,
        entered_ip=ip,
        history=history,
        stats=stats,
        records=records,
        flagged_records=flagged_records,
        selected_filter=selected_filter
    )
@app.route("/flagged", methods=["GET", "POST"])
def flagged():
    if request.method == "POST":
        ip = request.form.get("ip", "").strip()
        flag_value = request.form.get("flagged", type=int)

        if ip and flag_value in (0, 1):
            update_flag(ip, flag_value)

        return redirect(url_for("flagged"))

    records = get_all_records()
    flagged_records = get_flagged_ips()

    return render_template(
        "flagged.html",
        records=records,
        flagged_records=flagged_records
    )

@app.route("/check")
def check():

    ip = request.args.get("ip", "").strip()

    if not ip:
        return "No IP provided. Please provide an IP address to check."

    return process_ip(ip)


if __name__ == "__main__":
    app.run(debug=True)