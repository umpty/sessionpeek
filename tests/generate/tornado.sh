set -e
pip install -q tornado 2>&1 | grep -v notice | tail -3
python /gen/signed_value.py /out
