import json, sys
import bottle

rows = []
for i in range(20):
    secret = f"fake-bottle-key-{i}"
    value = bottle.cookie_encode(("session", {"user": f"user{i}", "n": i}), secret).decode()
    rows.append({"format": "bottle", "value": value, "secret": secret})
with open(sys.argv[1] + "/bottle.jsonl", "w") as f:
    for row in rows:
        f.write(json.dumps(row, sort_keys=True) + "\n")
print("written", len(rows))
