set -e
mkdir /w && cd /w && npm init -y >/dev/null && npm install --silent express express-session cookie-session cookie-parser 2>&1 | tail -3
NODE_PATH=/w/node_modules node /gen/node.js /out
