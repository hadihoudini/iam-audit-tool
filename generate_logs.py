import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import random

random.seed(42)
np.random.seed(42)

users = ['alice', 'bob', 'charlie', 'diana', 'eve', 'frank']
roles = {
    'alice': 'admin',
    'bob': 'developer',
    'charlie': 'developer',
    'diana': 'analyst',
    'eve': 'analyst',
    'frank': 'viewer'
}
role_resources = {
    'admin': ['s3', 'ec2', 'iam', 'rds', 'lambda'],
    'developer': ['s3', 'ec2', 'lambda'],
    'analyst': ['s3', 'rds'],
    'viewer': ['s3']
}
locations = [
    ('London', 51.5074, -0.1278),
    ('Manchester', 53.4808, -2.2426),
    ('Birmingham', 52.4862, -1.8904),
    ('Leeds', 53.8008, -1.5491),
    ('New York', 40.7128, -74.0060),
    ('Moscow', 55.7558, 37.6176),
]

rows = []
base_time = datetime(2025, 1, 1, 8, 0, 0)

for _ in range(300):
    user = random.choice(users)
    role = roles[user]
    normal_loc = random.choice(locations[:4])
    ts = base_time + timedelta(minutes=random.randint(0, 43200))
    resource = random.choice(role_resources[role])
    rows.append({
        'timestamp': ts.strftime('%Y-%m-%d %H:%M:%S'),
        'user': user,
        'role': role,
        'action': random.choice(['GetObject', 'PutObject', 'DescribeInstances', 'ListBuckets']),
        'resource': resource,
        'location': normal_loc[0],
        'lat': normal_loc[1] + np.random.normal(0, 0.01),
        'lon': normal_loc[2] + np.random.normal(0, 0.01),
        'status': 'success'
    })

# impossible travel — bob logs in from London then Moscow 10 mins later
t1 = datetime(2025, 1, 5, 14, 0, 0)
t2 = t1 + timedelta(minutes=10)
rows.append({'timestamp': t1.strftime('%Y-%m-%d %H:%M:%S'), 'user': 'bob', 'role': 'developer', 'action': 'GetObject', 'resource': 's3', 'location': 'London', 'lat': 51.5074, 'lon': -0.1278, 'status': 'success'})
rows.append({'timestamp': t2.strftime('%Y-%m-%d %H:%M:%S'), 'user': 'bob', 'role': 'developer', 'action': 'GetObject', 'resource': 's3', 'location': 'Moscow', 'lat': 55.7558, 'lon': 37.6176, 'status': 'success'})

# brute force — eve fails 8 times in 2 mins
bf_time = datetime(2025, 1, 10, 9, 0, 0)
for i in range(8):
    rows.append({'timestamp': (bf_time + timedelta(seconds=i*15)).strftime('%Y-%m-%d %H:%M:%S'), 'user': 'eve', 'role': 'analyst', 'action': 'Login', 'resource': 'auth', 'location': 'Leeds', 'lat': 53.8008, 'lon': -1.5491, 'status': 'failed'})

# privilege escalation — frank (viewer) accesses ec2
rows.append({'timestamp': datetime(2025, 1, 12, 11, 0, 0).strftime('%Y-%m-%d %H:%M:%S'), 'user': 'frank', 'role': 'viewer', 'action': 'DescribeInstances', 'resource': 'ec2', 'location': 'Manchester', 'lat': 53.4808, 'lon': -2.2426, 'status': 'success'})
rows.append({'timestamp': datetime(2025, 1, 12, 11, 5, 0).strftime('%Y-%m-%d %H:%M:%S'), 'user': 'frank', 'role': 'viewer', 'action': 'PutObject', 'resource': 'iam', 'location': 'Manchester', 'lat': 53.4808, 'lon': -2.2426, 'status': 'success'})

df = pd.DataFrame(rows)
df = df.sort_values('timestamp').reset_index(drop=True)
df.to_csv('/home/claude/iam_audit/iam_logs.csv', index=False)
print(f'Generated {len(df)} log entries')
