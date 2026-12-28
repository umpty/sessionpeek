const fs = require("fs");
const http = require("http");
const express = require("express");
const session = require("express-session");
const cookieSession = require("cookie-session");
const cookieParser = require("cookie-parser");

const out = process.argv[2];
const rows = { "express-session": [], "cookie-session": [], "cookie-parser": [] };

function get(port, path) {
  return new Promise((resolve, reject) => {
    http.get({ port, host: "127.0.0.1", path }, (res) => {
      res.resume();
      res.on("end", () => resolve(res.headers["set-cookie"] || []));
    }).on("error", reject);
  });
}

async function serve(app, work) {
  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try { await work(server.address().port); } finally { server.close(); }
}

async function main() {
  for (let i = 0; i < 40; i++) {
    const secret = i % 10 === 0 ? "keyboard cat" : `fake-express-key-${i}`;
    const app = express();
    app.use(session({ secret, resave: false, saveUninitialized: true, cookie: { httpOnly: i % 2 === 0, secure: false, maxAge: 3600000 } }));
    app.get("/", (req, res) => { req.session.user = { id: 1000 + i, email: `user${i}@example.com` }; res.send("ok"); });
    await serve(app, async (port) => {
      for (const line of await get(port, "/")) rows["express-session"].push({ format: "express-session", value: line, secret, setcookie: true });
    });
  }
  for (let i = 0; i < 40; i++) {
    const keys = [`fake-cs-key-${i}`];
    const app = express();
    app.use(cookieSession({ name: "session", keys, maxAge: 3600000 }));
    app.get("/", (req, res) => { req.session.userId = 1000 + i; req.session.email = `user${i}@example.com`; req.session.role = i % 2 ? "admin" : "user"; res.send("ok"); });
    await serve(app, async (port) => {
      for (const line of await get(port, "/")) rows["cookie-session"].push({ format: "cookie-session", value: line, secret: keys[0], payload: { userId: 1000 + i, email: `user${i}@example.com`, role: i % 2 ? "admin" : "user" } });
    });
  }
  for (let i = 0; i < 20; i++) {
    const secret = `fake-cp-key-${i}`;
    const app = express();
    app.use(cookieParser(secret));
    app.get("/", (req, res) => { res.cookie("prefs", { theme: "dark", n: i }, { signed: true }); res.cookie("plain", `value-${i}`, { signed: true }); res.send("ok"); });
    await serve(app, async (port) => {
      for (const line of await get(port, "/")) rows["cookie-parser"].push({ format: "cookie-parser", value: line, secret });
    });
  }
  for (const [name, list] of Object.entries(rows)) fs.writeFileSync(`${out}/${name}.jsonl`, list.map((r) => JSON.stringify(r)).join("\n") + "\n");
  console.log("written", Object.fromEntries(Object.entries(rows).map(([k, v]) => [k, v.length])));
}
main();
