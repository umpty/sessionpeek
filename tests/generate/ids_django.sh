set -e
pip install -q django 2>&1 | grep -v -i "notice\|warning" | tail -2 || true
python /gen/ids_django.py /out
