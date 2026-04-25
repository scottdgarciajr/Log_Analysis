import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timedelta
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import statistics
import csv
import math

file_path = "SecurityLog-rev2.xml"

# =========================
# TIME HANDLING
# =========================
def to_est(dt):
    return dt - timedelta(hours=5)

def format_time(dt):
    return dt.strftime("%b %d, %Y, %I:%M %p EST").replace(" 0", " ")

# =========================
# LOAD XML
# =========================
tree = ET.parse(file_path)
root = tree.getroot()

ns = {"ns": "http://schemas.microsoft.com/win/2004/08/events/event"}
events = root.findall("ns:Event", ns)

# =========================
# STORAGE
# =========================
timestamps = []
human_users = []
machine_users = []
failed_users = []

hourly_4624 = defaultdict(int)
hourly_4624_human = defaultdict(int)
hourly_4625 = defaultdict(int)

log_cleared = []

# =========================
# PARSE
# =========================
for event in events:
    system = event.find("ns:System", ns)
    eventdata = event.find("ns:EventData", ns)

    event_id = system.find("ns:EventID", ns).text
    ts = system.find("ns:TimeCreated", ns).attrib["SystemTime"]

    dt = to_est(datetime.fromisoformat(ts.replace("Z", "")))
    timestamps.append(dt)

    hour = dt.replace(minute=0, second=0, microsecond=0)

    user = None
    if eventdata is not None:
        for d in eventdata.findall("ns:Data", ns):
            if d.attrib.get("Name") == "TargetUserName":
                user = d.text

    if event_id == "4624":
        if user and user != "-":
            if user.endswith("$"):
                machine_users.append(user)
            else:
                human_users.append(user)
                hourly_4624_human[hour] += 1

        hourly_4624[hour] += 1

    elif event_id == "4625":
        if user:
            failed_users.append(user)
        hourly_4625[hour] += 1

    elif event_id == "1102":
        log_cleared.append(dt)

# =========================
# ANALYSIS
# =========================
start = min(timestamps)
end = max(timestamps)

human_counts = Counter(human_users)
fail_counts = Counter(failed_users)

all_hours = sorted(hourly_4624.keys())
values = [hourly_4624[h] for h in all_hours]

mean = statistics.mean(values)
stdev = statistics.stdev(values) if len(values) > 1 else 0

# Z-score anomaly detection
hourly_zscore = {}
for h in all_hours:
    hourly_zscore[h] = ((hourly_4624[h] - mean) / stdev) if stdev > 0 else 0

anomalies = {h: hourly_4624[h] for h in all_hours if hourly_zscore[h] >= 2}

after_hours = {h: hourly_4624[h] for h in all_hours if 0 <= h.hour <= 5}

# =========================
# TERMINAL OUTPUT
# =========================
print("\n" + "="*60)
print("SECURITY LOG ANALYSIS SUMMARY")
print("="*60)

print("\n[Overview]")
print(f"First Event : {format_time(start)}")
print(f"Last Event  : {format_time(end)}")
print(f"Total Events: {len(events)}")

print("\n[Top Human User Logons]")
print(f"{'User':<25} {'Logon Count'}")
print("-"*40)
for user, count in human_counts.most_common(10):
    print(f"{user:<25} {count}")

print("\n[ALL HUMAN USER LOGONS]")
print(f"{'User':<25} {'Logon Count'}")
print("-" * 40)

for user, count in sorted(human_counts.items(), key=lambda x: x[1], reverse=True):
    print(f"{user:<25} {count}")
print("\n[Authentication Anomalies (Z-Score >= 2)]")
for h in all_hours:
    if hourly_zscore[h] >= 2:
        print(f"{format_time(h)} → {hourly_4624[h]} logons (Z={hourly_zscore[h]:.2f})")

print("\n[After-Hours Activity (00:00–05:00 EST)]")
for h, c in after_hours.items():
    print(f"{format_time(h)} → {c} logons")

print("\n[Indicators of Compromise]")
if log_cleared:
    print("- Security log clearing detected")
if fail_counts:
    print("- Failed authentication attempts observed")

# =========================
# HOURLY TABLE (FULL)
# =========================
print("\n" + "="*60)
print("HOURLY LOGON TABLE (ALL 4624 EVENTS)")
print("="*60)
print(f"{'Time (EST)':<30} {'Logons':<10} {'Z-Score'}")
print("-"*60)

for h in all_hours:
    print(f"{format_time(h):<30} {hourly_4624[h]:<10} {hourly_zscore[h]:.2f}")

# =========================
# CSV EXPORT
# =========================
with open("hourly_logons_report.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["Time (EST)", "All Logons", "Human Logons", "Z-Score"])

    for h in all_hours:
        writer.writerow([
            format_time(h),
            hourly_4624[h],
            hourly_4624_human.get(h, 0),
            round(hourly_zscore[h], 3)
        ])

# =========================
# TOP USERS BAR CHART
# =========================
top_users = human_counts.most_common(10)
users = [u[0] for u in top_users]
counts = [u[1] for u in top_users]

plt.figure()
plt.bar(users, counts)
plt.xticks(rotation=45, ha="right")
plt.title("Top 10 Human User Logons")
plt.xlabel("User")
plt.ylabel("Logon Count")
plt.tight_layout()
plt.savefig("top_users.png")
plt.show()

# =========================
# ALL USERS BAR CHART (HORIZONTAL)
# =========================
all_users = sorted(human_counts.items(), key=lambda x: x[1], reverse=True)

users = [u[0] for u in all_users]
counts = [u[1] for u in all_users]

plt.figure(figsize=(10, 6))

plt.barh(users, counts)
plt.gca().invert_yaxis()  # highest count at top

plt.title("All Human User Logons")
plt.xlabel("Logon Count")
plt.ylabel("User")

plt.tight_layout()
plt.savefig("all_users.png")
plt.show()

# =========================
# BASELINE GRAPH
# =========================
plt.figure()
plt.plot(all_hours, values)
ax = plt.gca()
ax.xaxis.set_major_formatter(mdates.DateFormatter('%b %d, %Y, %I:%M %p'))
plt.xticks(rotation=45)
plt.title("All Logons Per Hour (Event ID 4624)")
plt.xlabel("Time (EST)")
plt.ylabel("Logons")
plt.tight_layout()
plt.savefig("4624_all_logons.png")
plt.show()

# =========================
# HUMAN LOGONS GRAPH
# =========================
hours_human = sorted(hourly_4624_human.keys())
counts_human = [hourly_4624_human[h] for h in hours_human]

plt.figure()
plt.plot(hours_human, counts_human)
ax = plt.gca()
ax.xaxis.set_major_formatter(mdates.DateFormatter('%b %d, %Y, %I:%M %p'))
plt.xticks(rotation=45)
plt.title("Human User Logons Per Hour")
plt.xlabel("Time (EST)")
plt.ylabel("Logons")
plt.tight_layout()
plt.savefig("4624_human_only.png")
plt.show()

# =========================
# ANNOTATED GRAPH
# =========================
plt.figure()
plt.plot(all_hours, values)

for h in anomalies:
    plt.scatter(h, hourly_4624[h])
    plt.text(h, hourly_4624[h], "Anomaly", fontsize=8)

for h, c in after_hours.items():
    plt.scatter(h, c)
    plt.text(h, c, "After-hours", fontsize=8)

ax = plt.gca()
ax.xaxis.set_major_formatter(mdates.DateFormatter('%b %d, %Y, %I:%M %p'))
plt.xticks(rotation=45)
plt.title("Annotated Logon Analysis")
plt.xlabel("Time (EST)")
plt.ylabel("Logons")
plt.tight_layout()
plt.savefig("final_4624_analysis.png")
plt.show()

# =========================
# SOC NARRATIVE SUMMARY
# =========================
print("\n" + "="*60)
print("SECURITY INCIDENT NARRATIVE SUMMARY")
print("="*60)

print(f"""
Monitoring Period: {format_time(start)} → {format_time(end)}

Baseline:
- Mean hourly logons: {mean:.2f}
- Standard deviation: {stdev:.2f}

Findings:
- {len(anomalies)} anomaly windows detected (Z >= 2)
- {len(after_hours)} after-hours windows detected
- {len(fail_counts)} accounts involved in failed logons

Risk Indicators:
""")

if log_cleared:
    print("- CRITICAL: Security log clearing detected")

if anomalies:
    print("- Elevated authentication activity outside normal baseline")

if fail_counts:
    print("- Potential credential attack patterns observed")

print("\nConclusion:")
print("Authentication activity shows intermittent anomalies and off-hours access patterns requiring validation against authorized administrative activity.")
