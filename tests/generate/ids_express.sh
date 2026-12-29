set -e
mkdir -p /g && cd /g
npm install --silent --no-audit --no-fund uid-safe cookie-signature express-session 2>&1 | tail -2
cp /gen/ids_express.js /g/ids_express.js
node ids_express.js /out
