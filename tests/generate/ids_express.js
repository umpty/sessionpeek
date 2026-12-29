const fs = require("fs");
const uid = require("uid-safe");
const signature = require("cookie-signature");

const rows = [];
for (let i = 0; i < 1000; i++) {
  const id = uid.sync(24);
  rows.push(JSON.stringify({ format: "id-express", value: "s:" + signature.sign(id, "fake-key-" + (i % 7)) }));
}
fs.writeFileSync(process.argv[2] + "/ids-express.jsonl", rows.join("\n") + "\n");
console.log("written", rows.length);
