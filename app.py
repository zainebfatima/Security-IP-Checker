from uuid import uuid4
from flask import Flask, request, render_template, redirect, url_for, Response, session
import csv
import io
import json
from ip_checker.validator import check_ip_format, get_ip_version,find_duplicate_ips
from ip_checker.database import (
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
)

app = Flask(__name__)
app.secret_key = "your-development-secret-key"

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
    report_id = None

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

        cleaned_ips = [
            check_ip_format(ip)
            for ip in ip_list
]

        duplicate_candidates = set(find_duplicate_ips(
            ip for ip in cleaned_ips
            if ip != "Invalid IP format"
))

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
                seen_valid_ips.add(cleaned_ip)
                version = get_ip_version(cleaned_ip)
                version_name = f"IPv{version}"

                if cleaned_ip in flagged_ips:
                    record_activity(cleaned_ip, "Flagged", version_name)
                    result = "Flagged IP"
                    status = "Flagged"
                    details = "IP is on the flagged list"

                elif cleaned_ip in duplicate_candidates:
                    record_activity(cleaned_ip, "Duplicate", version_name)
                    result = "Duplicate IP"
                    status = "Duplicate"
                    details = "Duplicate IP"

                else:
                    insert_ip(cleaned_ip)
                    record_activity(cleaned_ip, "Valid", version_name)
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
    else:
        ip = request.args.get("ip", "").strip()

        if request.method == "GET":
            report_id = session.get("report_id")

    if report_id:
        saved_results = get_bulk_report(report_id)

        bulk_results = [
            {
                "ip": row[0],
                "status": row[1],
                "details": row[2]
            }
            for row in saved_results
        ]

    if ip:
        result = process_ip(ip)

    selected_filter = request.args.get("filter", "All")

    if selected_filter not in ("All", "Valid", "Invalid", "Duplicate", "Flagged",):
        selected_filter = "All"
        

    if selected_filter == "All":
            history = get_activity_history()


    else:
        history = get_activity_history(selected_filter)

    stats = get_dashboard_stats()
    records = get_all_records()
    flagged_records = get_flagged_ips()

    
 
    if bulk_results:

        total_ips = len(bulk_results)

        valid_ips = sum(1 for item in bulk_results if item["status"] == "Valid")
        invalid_ips = sum(1 for item in bulk_results if item["status"] == "Invalid")
        duplicate_ips = sum(1 for item in bulk_results if item["status"] == "Duplicate")
        flagged_ips = sum(1 for item in bulk_results if item["status"] == "Flagged")

    if request.method == "POST":   
        report_id = str(uuid4())
        save_bulk_report(report_id, bulk_results)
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
        stats=stats,
        records=records,
        flagged_records=flagged_records,
        selected_filter=selected_filter
    )

@app.route("/export-csv")
def export_csv():
    report_id = session.get("report_id")

    if not report_id:
        return "No bulk report available."

    results = get_bulk_report(report_id)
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
    report_id = session.get("report_id")

    if not report_id:
        return "No bulk report available."

    results = get_bulk_report(report_id)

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
        flagged_records=flagged_records,
        bulk_results=[]
    )

@app.route("/check")
def check():

    ip = request.args.get("ip", "").strip()

    if not ip:
        return "No IP provided. Please provide an IP address to check."

    return process_ip(ip)


if __name__ == "__main__":
    app.run(debug=True)