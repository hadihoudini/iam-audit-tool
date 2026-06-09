# IAM Audit Tool

A Zero-Trust IAM security audit tool that analyses identity and access management logs to detect threats in real time. Built in Python with no external dependencies beyond pandas and numpy.

## What it detects

- **Impossible Travel** — flags logins from two locations that are physically impossible given the time between them (e.g. London → Moscow in 10 minutes)
- **Brute Force** — detects multiple failed login attempts within a short time window
- **Privilege Violations** — identifies users accessing resources outside their assigned role permissions

## Output

Colour-coded terminal output with severity ratings (HIGH / MEDIUM) and a full `audit_report.csv` saved automatically.

## Run it

```
pip install pandas numpy
python generate_logs.py
python iam_audit.py
```

`generate_logs.py` creates the sample IAM log dataset. `iam_audit.py` runs the full audit and saves results to `audit_report.csv`.

## Example output

```
── Impossible Travel Detection ──────────────
[HIGH] IMPOSSIBLE_TRAVEL
User     : bob
Detail   : London → Moscow in 10 min (2501 km, 15003 km/h)
Timestamp: 2025-01-05 14:10:00

── Brute Force Detection ────────────────────
[HIGH] BRUTE_FORCE
User     : eve
Detail   : 8 failed login attempts within 5 minutes
Timestamp: 2025-01-10 09:00:00

── Privilege Violation Detection ────────────
[MEDIUM] PRIVILEGE_VIOLATION
User     : frank
Detail   : Role 'viewer' accessed 'ec2' — not permitted
Timestamp: 2025-01-12 11:00:00
```

## Requirements

Python 3.10+, pandas, numpy. No API keys or cloud accounts needed.

## Why I built this

Zero-Trust security and IAM auditing are increasingly important as organisations move to cloud environments. I wanted to implement the core detection techniques — impossible travel using Haversine distance, behavioural brute-force thresholds, and role-based access violation detection — from scratch in Python without relying on enterprise tooling.
