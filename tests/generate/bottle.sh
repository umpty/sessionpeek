set -e
pip install -q bottle 2>&1 | grep -v notice | tail -3
python /gen/bottle_cookie.py /out
