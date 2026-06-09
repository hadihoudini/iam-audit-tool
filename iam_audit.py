import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import math
import csv
import sys
import os

R = "\033[0m"
RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
CYAN = "\033[96m"
BOLD = "\033[1m"
DIM = "\033[2m"

LOG_FILE = 'iam_logs.csv'
REPORT_FILE = 'audit_report.csv'

ROLE_PERMISSIONS = {
    'admin':     ['s3', 'ec2', 'iam', 'rds', 'lambda'],
    'developer': ['s3', 'ec2', 'lambda'],
    'analyst':   ['s3', 'rds'],
    'viewer':    ['s3']
}

BRUTE_WINDOW_MINS = 5
BRUTE_THRESHOLD = 5
TRAVEL_SPEED_KMH = 900

def col(text, c):
    return f"{c}{text}{R}"

def haversine(lat1, lon1, lat2, lon2):
    R = 6371
    lat1, lon1, lat2, lon2 = map(math.radians, [lat1, lon1, lat2, lon2])
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    a = math.sin(dlat/2)**2 + math.cos(lat1)*math.cos(lat2)*math.sin(dlon/2)**2
    return 2 * R * math.asin(math.sqrt(a))

def load_logs(path):
    df = pd.read_csv(path, parse_dates=['timestamp'])
    df = df.sort_values('timestamp').reset_index(drop=True)
    return df

def check_impossible_travel(df):
    alerts = []
    for user, group in df.groupby('user'):
        group = group.sort_values('timestamp').reset_index(drop=True)
        for i in range(1, len(group)):
            prev = group.iloc[i-1]
            curr = group.iloc[i]
            if prev['location'] == curr['location']:
                continue
            dist_km = haversine(prev['lat'], prev['lon'], curr['lat'], curr['lon'])
            mins = (curr['timestamp'] - prev['timestamp']).total_seconds() / 60
            if mins <= 0:
                continue
            speed = (dist_km / mins) * 60
            if speed > TRAVEL_SPEED_KMH:
                alerts.append({
                    'type': 'IMPOSSIBLE_TRAVEL',
                    'user': user,
                    'detail': f"{prev['location']} → {curr['location']} in {mins:.0f} min ({dist_km:.0f} km, {speed:.0f} km/h)",
                    'timestamp': str(curr['timestamp']),
                    'severity': 'HIGH'
                })
    return alerts

def check_brute_force(df):
    alerts = []
    failed = df[df['status'] == 'failed'].copy()
    for user, group in failed.groupby('user'):
        group = group.sort_values('timestamp').reset_index(drop=True)
        for i in range(len(group)):
            window_end = group.iloc[i]['timestamp'] + timedelta(minutes=BRUTE_WINDOW_MINS)
            count = ((group['timestamp'] >= group.iloc[i]['timestamp']) & (group['timestamp'] <= window_end)).sum()
            if count >= BRUTE_THRESHOLD:
                alerts.append({
                    'type': 'BRUTE_FORCE',
                    'user': user,
                    'detail': f"{count} failed login attempts within {BRUTE_WINDOW_MINS} minutes",
                    'timestamp': str(group.iloc[i]['timestamp']),
                    'severity': 'HIGH'
                })
                break
    return alerts

def check_privilege_escalation(df):
    alerts = []
    for _, row in df.iterrows():
        role = row['role']
        resource = row['resource']
        if role not in ROLE_PERMISSIONS:
            continue
        if resource not in ROLE_PERMISSIONS[role] and resource not in ['auth']:
            alerts.append({
                'type': 'PRIVILEGE_VIOLATION',
                'user': row['user'],
                'detail': f"Role '{role}' accessed '{resource}' — not permitted",
                'timestamp': str(row['timestamp']),
                'severity': 'MEDIUM'
            })
    return alerts

def print_banner():
    print(col("""
  ╔══════════════════════════════════════════════════╗
  ║     Zero-Trust IAM Audit Tool — Abdul Hadi      ║
  ║   Impossible Travel · Brute Force · Privilege   ║
  ╚══════════════════════════════════════════════════╝
""", CYAN))

def print_alerts(alerts):
    if not alerts:
        print(col("  No alerts detected.", GREEN))
        return
    for a in alerts:
        sev_col = RED if a['severity'] == 'HIGH' else YELLOW
        sev_label = f"[{a['severity']}]"
        print(f"  {col(sev_label, sev_col)} {col(a['type'], BOLD)}")
        print(f"  {col('User     :', DIM)} {a['user']}")
        print(f"  {col('Detail   :', DIM)} {a['detail']}")
        print(f"  {col('Timestamp:', DIM)} {a['timestamp']}")
        print()

def print_summary(df, all_alerts):
    high = sum(1 for a in all_alerts if a['severity'] == 'HIGH')
    med  = sum(1 for a in all_alerts if a['severity'] == 'MEDIUM')
    users = df['user'].nunique()
    print(col('  ── Summary ──────────────────────────────────', CYAN))
    print(f"  Total log entries : {len(df)}")
    print(f"  Unique users      : {users}")
    print(f"  Total alerts      : {len(all_alerts)}")
    print(f"  High severity     : {col(str(high), RED)}")
    print(f"  Medium severity   : {col(str(med), YELLOW)}")
    print()

def save_report(alerts):
    if not alerts:
        return
    with open(REPORT_FILE, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['type', 'user', 'detail', 'timestamp', 'severity'])
        writer.writeheader()
        writer.writerows(alerts)
    print(col(f"  Report saved to {REPORT_FILE}", GREEN))

def main():
    print_banner()
    if not os.path.isfile(LOG_FILE):
        print(col(f"  Error: {LOG_FILE} not found.", RED))
        sys.exit(1)

    print(col(f"  Loading logs from {LOG_FILE}...\n", DIM))
    df = load_logs(LOG_FILE)

    print(col("  ── Impossible Travel Detection ──────────────", CYAN))
    travel_alerts = check_impossible_travel(df)
    print_alerts(travel_alerts)

    print(col("  ── Brute Force Detection ────────────────────", CYAN))
    brute_alerts = check_brute_force(df)
    print_alerts(brute_alerts)

    print(col("  ── Privilege Violation Detection ────────────", CYAN))
    priv_alerts = check_privilege_escalation(df)
    print_alerts(priv_alerts)

    all_alerts = travel_alerts + brute_alerts + priv_alerts
    print_summary(df, all_alerts)
    save_report(all_alerts)

if __name__ == '__main__':
    main()
