import json, sys
import django
from django.conf import settings

settings.configure()
django.setup()
from django.contrib.sessions.backends.cache import SessionStore

rows = []
for _ in range(1000):
    store = SessionStore()
    store.create()
    rows.append({"format": "id-django", "value": store.session_key})
with open(sys.argv[1] + "/ids-django.jsonl", "w") as f:
    for row in rows:
        f.write(json.dumps(row) + "\n")
print("written", len(rows))
