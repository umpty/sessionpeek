import json, sys, time
from tornado.web import create_signed_value

rows = []
for i in range(20):
    secret = "secret" if i % 5 == 0 else f"fake-tornado-key-{i}"
    version = 1 if i % 4 == 3 else 2
    value = create_signed_value(secret, "session", json.dumps({"user": f"user{i}", "n": i}), version=version).decode()
    rows.append({"format": "tornado", "value": value, "listed": secret == "secret", "version": version})
with open(sys.argv[1] + "/tornado.jsonl", "w") as f:
    for row in rows:
        f.write(json.dumps(row, sort_keys=True) + "\n")
print("written", len(rows))
