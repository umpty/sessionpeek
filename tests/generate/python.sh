set -e
pip install -q flask django pyjwt cryptography jwcrypto 2>&1 | grep -v notice | tail -3
python /gen/python.py /out
python -m venv /old && /old/bin/pip install -q 'itsdangerous==0.24' 2>&1 | grep -v notice | tail -2
/old/bin/python /gen/python.py /out old
