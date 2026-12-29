<img src=".github/logo.svg" width="72" height="72" alt="">

# sessionpeek

Tells a developer what a session cookie or token of their own application is, what others can read in it and what is weak, without sending it anywhere.

Not released yet.

## Install and update

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- sessionpeek
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/sessionpeek` and `brew upgrade`.

## Usage

Copy the Set-Cookie line from the developer tools of the browser, or a cookie or token from your application, and pipe it in. This line:

```
Set-Cookie: session=eyJ1c2VyX2lkIjo0NzExLCJlbWFpbCI6ImFsaWNlQGV4YW1wbGUuY29tIiwicm9sZSI6ImFkbWluIn0.azKJOA.i5fbZSLRHYOkA4nGM99tg7ps5Lk; Path=/; HttpOnly; SameSite=Lax
```

Run as `pbpaste | sessionpeek --at 2026-12-29T09:00:00Z`, it answers as below. `--at` fixes the time that it judges by, so that the example stays what it was when it was written: without it the time is now.

```
cookie session (Set-Cookie)
itsdangerous signed value, signed, NOT encrypted: anybody who has it can read this
  user_id number, email email address (17 characters), role text (5 characters)
  signature HMAC-SHA1
  made 2026-12-28 16:07 UTC
  if this is a Flask session: Flask accepts it for 31 days by default, here until 2027-01-28 16:07 UTC (in 30 days); Starlette and FastAPI sessions use 14 days; the application can set another time
  read as a Set-Cookie line
Set-Cookie: HttpOnly present, Secure missing, SameSite=Lax, name without __Host-
  no Expires or Max-Age: the browser drops it when it closes, most browsers may restore it
  Path=/
cookie line: 1 weak point
value: judged
1 weak point, 2 notes
  weak SP-COOKIE-SECURE: Secure is missing: the browser also sends this cookie over plain HTTP, where anybody on the network can read it
  note SP-READABLE-PERSONAL: personal data in a value that anybody holding it can read: email
  note SP-COOKIE-PREFIX: the name has no __Host- prefix: another site of the same domain can set a cookie with this name
Not known:
  whether the server checks the signature at all
  whether the server enforces the time, and refuses the value after sign out
  whether the signing secret is guessable: --known-secrets tries a short list, for your own application only
```

What is inside the value is shown as kinds and lengths. `--reveal` shows the content, with personal data cut down and credentials hidden: `user_id 4711, email a***@example.com, role admin`.

On a terminal, `sessionpeek` asks for the value and shows nothing of what is pasted. It reads until the terminal has been silent for a moment, so a whole response of several lines can be pasted, and it throws away what is left before it gives the terminal back. A paste that is too large, or that holds a control-D, is still read to its end and thrown away. Nothing of a paste reaches the shell when the terminal marks a paste (most terminals do, and so does the shell, when it asks for it; a control-C or, on a terminal without marks, a control-D inside a paste still ends the reading at once); on a terminal that does not, a paste of several lines whose lines come more than half a second apart is split between this program and the shell. From a file: `sessionpeek --file headers.txt`. The input can be a bare value, a `Set-Cookie`, `Cookie` or `Authorization` line, or a whole response: the lines that are none of those are not read, and the output says how many.

A value that is only an id says what it can say about the id. The cookie line is judged apart from it, so a hardened cookie with an id is in order:

```
$ echo 'Set-Cookie: __Host-sid=626hvga5mhvmgl95gbxk7f50t1be80i9; Path=/; Secure; HttpOnly; SameSite=Lax' | sessionpeek
cookie __Host-sid (Set-Cookie)
Unknown format (a guess), no known format matches: nothing readable was recognised in it
  the value has 32 characters of lowercase letters and digits (at most 165 bits, if every character were random)
  as base64 it is 24 bytes of binary data
  a single value cannot show whether it is random: only that it is too small, or has a pattern
  read as a Set-Cookie line
Set-Cookie: HttpOnly present, Secure present, SameSite=Lax, name with __Host-
  no Expires or Max-Age: the browser drops it when it closes, most browsers may restore it
  Path=/
cookie line: in order
value: looks like only an id: nothing readable was recognised in it
0 weak points, 0 notes
Not known:
  what the value is for and whether the server trusts it
  whether the value is random: one value cannot show that
```

More:

```sh
sessionpeek --file response-headers.txt --json
pbpaste | sessionpeek --known-secrets
pbpaste | sessionpeek --at 2026-12-20T14:02:00Z
```

`sessionpeek --help` describes every option, every exit code and every JSON field. `sessionpeek completions <shell>` prints a completion script and `sessionpeek man` the manual page.

### What it recognises

| Format | Says |
|---|---|
| JWT (RFC 7519) | claims, times, algorithm, and the faults of RFC 8725: `none`, no signature, a time written in milliseconds, names that occur twice, a header that names the key, no `iss` or `aud` |
| JWE | only the header, as that is all there is |
| itsdangerous (Flask, Starlette and others) | payload, also when compressed, time, also from before itsdangerous 1.1. It is a Flask session only if it looks like one, and then the 31 days of Flask are said under that condition |
| Django `signing` and sessions in cookies | payload, time, the hash |
| Express, cookie-signature, cookie-session | a signed id or JSON, and the `.sig` cookie of cookie-session |
| Rails | the envelope of a signed cookie with its purpose and end, an encrypted cookie (AES-GCM, and AES-CBC of before 5.2), Ruby objects |
| Laravel | the encrypted envelope and its cipher |
| Phoenix and Plug | signed sessions and tokens with their time, encrypted ones |
| Spring Security, Symfony | the remember-me cookie, with the end time and the hash or signature |
| Tornado | `create_signed_value`, with its time and its secret when it is in the list |
| ASP.NET Core | Data Protection values |
| Java, Python pickle, PHP objects and arrays, Ruby Marshal | recognised by their first bytes, also in base64 and in gzip, never loaded, and weak |
| JSON, base64 of JSON, hex of JSON, `j:` JSON, text such as `a=b;c=d` in plain, base64 or hex | readable by everybody. Where no signature is recognised in it, it is weak, and where a part of it looks like a signature (a hash, or a name such as `sig` or `mac`), it is not judged |
| HTTP Basic | weak, and the password is never shown |
| Anything else | length, characters, the most bits it can hold, a UUID version, patterns |

How sure it is stands next to the name: certain when the structure and the content inside check out, likely when only the structure does, and a guess when only the shape fits. When two formats fit it lists both. A value that no format fits is called unknown, and that is a result too.

### What it shows of the content

By default a field shows its kind and its length and nothing of what it holds: `email email address (17 characters)`, `role text (5 characters)`, `user_id number`. Nothing of a value is printed, not its bytes, not its first characters. What is printed from inside a value, without `--reveal`, is this and no more: kinds and lengths; times and sizes; the registered names of algorithms (`HS256`, `RSA-OAEP`); the names of the fields of content that was encoded (base64, hex, compressed), unless a name looks like a token; the format that a value looks like. Text that stands in a value as it was pasted (plain JSON, `a=b;c=d`) shows its fields as `field 1`, `field 2`. The key id, the purpose of a Rails value, an algorithm that is not registered, and the names that occur twice in a token are shown as a length. A test looks for every piece of four characters of every value of the corpus, in the text and in the JSON output, and finds none. Left out are pieces of only digits (times) and pieces without a capital letter or a digit, which are words of the output itself.

With `--reveal` the content is shown. Personal data is cut down: an email address keeps its first letter and its domain, names, phone numbers and addresses keep a letter. Anything that looks like a key, a token, a password hash, an address with a password in it or an identifier, or sits under a name such as `password`, `pass`, `pw`, `sid`, `otp`, `card` or `csrf_token`, is replaced by its length, also when it is a number. Long numbers that are not a time are hidden, and the names of fields are hidden when they look like a token. An `Authorization: Basic` line never shows its password. Control characters, escape codes and invisible characters in what a value holds are written as `\u{...}`, so they cannot change what the terminal shows.

### Weak points and notes

A **weak point** is certain from what is visible, and gives exit code 1: `alg` `none` or no algorithm, a signature that is empty, text that anybody can read and change, an `exp` so large that the token never ends (as when milliseconds are written; a missing `exp` is a note), a name twice in the token, a secret from the list, a serialized Java or Python object, an id of fewer than 64 bits or with a pattern, and in a Set-Cookie line a missing `Secure`, a missing `HttpOnly` (not on a cookie named like a CSRF token), `SameSite=None` without `Secure`, a `__Host-` name that the browser would refuse, a cookie above 4096 bytes. A **note** is advice, such as a missing `SameSite` or a name without a prefix, and never changes the exit code. Every finding has an identifier such as `SP-JWT-NONE` that stays the same, and [docs/findings.md](docs/findings.md) lists them all.

A value of an unknown format in a cookie whose name does not say that it is a session is not called weak: the name is read by whole words, also in camel case, so `session`, `sid`, `token`, `PHPSESSID` and `CGISESSID` are sessions and `sidebar`, `keyboard`, `user_lang`, `CookieConsent`, `theme` and `_ga` are not. What would be weak in a cookie like that becomes a note that starts with `if this is a session cookie`. A line that deletes a cookie, or that has no value, is not judged at all. A token that was recognised keeps all its weak points, whatever the name of its cookie is.

The cookie line (flags, scope, lifetime) and the value are judged apart, and the answer says both: `cookie line: 2 weak points`, `in order`, `not given` or `not judged` (a line that deletes the cookie, has no value, or has a name that does not say that it is a session cookie), and `value: judged` (a format known for certain), `looks like only an id: nothing readable was recognised in it` (the exact form of the session id of a known framework: PHP with 26 characters of `0-9a-v` or 32 hex, Django with 32 characters of `a-z0-9`, Tomcat with 32 capital hex and the name of the node after a dot, express-session with 32 characters of base64url under a signature; in a cookie that is called a session; and nothing readable comes out of it as base64, hex or base32, as text, as a run of letters, or unpacked with zlib or gzip. One value cannot prove more) or `not judged`. "0 weak points" never covers a part that was not judged. The exit code follows from both:

| Cookie line | Value | Exit |
|---|---|---|
| weak points | any | 1 |
| any line but one that deletes the cookie | weak points | 1 |
| in order | judged | 0 |
| in order | only an id | 0 |
| in order | not judged | 4 |
| not given | judged | 0 |
| not given | only an id | 4 |
| not given | not judged | 4 |
| not judged | any | 4 |

A name never makes a value fine: it can add a note or soften one, never make a part judged. What stands round a value is taken off and said: a word in front of it such as `Bearer`, quotes, a header line, a `curl` marker, URL encoding. A line such as `a=1; b=2` is read as a Cookie header, and one with attributes as a Set-Cookie line.

It never says that a value is safe. What cannot be seen from the value is listed under `Not known`: whether the server checks the signature at all, whether it enforces the time, whether sign out ends the session, how the secret was chosen. Without a Set-Cookie line the flags and the lifetime of the cookie are listed there too.

### `--known-secrets`

Tries 176 secrets that are left in tutorials and defaults (`secret`, `changeme`, `keyboard cat`, `your-256-bit-secret`) against the signature of itsdangerous values (Flask, Starlette), Django signed values, Express cookies and HS256, HS384 and HS512 tokens. It is meant for your own application, and is off unless asked for. The salts and key derivations that it tries are those that these libraries use by default: the Flask session, `itsdangerous.Signer` and `TimestampSigner`, a serializer without a salt of its own, Django `signing.dumps`, `TimestampSigner`, sessions in cookies, the messages cookie and `set_signed_cookie` with the name of the cookie. A secret that is found is printed masked, as `s*****`, with its length, and a match proves the format, so the value is then called certain and the weak point makes the exit code 1. When none is found it says how many it tried and with what, and that the secret can still be in the list when the application uses a salt of its own. It makes values never, and tries nothing else: no word list, no other formats.

### Exit codes

| Code | Means |
|---|---|
| 0 | no weak point, and every part that was given is judged (see the table below) |
| 1 | at least one weak point, in the cookie line or in the value |
| 2 | wrong usage, or the value was given as an argument |
| 3 | nothing could be read: empty, larger than 262,144 bytes, not text, more than 64 values, unreadable |
| 4 | no weak point, but a part was not judged |
| 101 | internal error: the place is printed, the input never |
| 130 | cancelled with Ctrl-C at the question |

## What it does with the value

The value is a secret and is treated like one.

- It is read from standard input, from a file or from a question that shows nothing, and never from an argument. An argument is refused with an explanation, and is not repeated in the message: it would already be in the process list and in the shell history.
- Nothing is sent. The program has no code to open a connection, and `tests/lab/network.sh` runs it on every value of the test corpus in a Linux container without a network, under a system call tracer, which shows no network call.
- Nothing is written to disk and nothing is logged. The core dump limit is set to zero, so a crash leaves no copy, and a panic prints where it happened and nothing of the input. A test runs every flow with every kind of failure and searches all output and all files for pieces of the value. On Linux the process also asks to be not dumpable.
- The buffers that hold the value, what is decoded from it, the names and the words that stand in front of it, and the keys and hash states that are made from it are overwritten before the program ends, and so is the part of the stack that the analysis used. `tests/lab/wipe.sh` holds the program at its last system call and searches its whole memory, in eight cases with a hidden token, a signed text, hex of JSON, a Rails signed value, a name and a word in front of a value, with and without `--known-secrets`: it finds nothing, and in a build with the overwriting taken out it finds the pieces, which is what makes the search mean something. This was tested on Linux. On macOS the same code runs, but no memory search was made there, so nothing is claimed for it. The terminal, the pipe and the kernel keep their own copies, which the program cannot reach.
- A value can be made to stall a program: compressed data that grows a thousand times, JSON nested 100,000 deep, an Erlang term that claims four billion entries. Everything is read with limits and is answered within the budgets below. Serialized Java and Python objects are recognised by their first bytes and never loaded.

### Test values

`tests/fixtures` holds over a thousand values made by the real frameworks with keys of our own, and the truth that the framework wrote down when it made them: Flask 3.1.3 with itsdangerous 2.2.0 and 0.24, Django 6.1.4, PyJWT 2.15.1, jwcrypto 1.6.4, Rails 8.1.4.1 in both formats, Laravel 13.49.0, ASP.NET Core 10 and the serializers of Java 25 and Python 3.13, and Express with express-session, cookie-session and cookie-parser, Plug and Phoenix in the versions that were current on 2026-12-28, Spring Security 6.5.1 (remember-me with SHA-256 and MD5), Symfony security-http 8.2.2 (remember-me) and Tornado 6.6.2 (`create_signed_value`, both forms). Two more frameworks that the program was not built for, Bottle 0.13.5 and Gorilla securecookie 1.1.2, give 40 values that are all answered as `unknown format`, not judged, with exit code 4 (`tests/fixtures/holdout-*.jsonl`). `tests/generate` has the scripts that made them. A test reads each value and compares the answer with that truth. Another gives 1,000 random values of the shapes of these formats and expects that none of them is named a format. A format that this tool recognises but that was never made by the real framework in this corpus is not claimed.

## Speed

Measured by `cargo bench` on an Apple M4 Max while other work kept the load average at about 35, so these are the numbers of a busy machine:

| | Median | Slowest 1 percent |
|---|---|---|
| start (`--version`), 200 runs | 13 ms | 216 ms |
| one cookie with `--known-secrets`, 200 runs | 24 ms | 202 ms |

The hostile inputs, best of five: a zlib stream of 100 MiB that holds zeros 288 ms, JSON nested 150,000 deep 17 ms, and the largest input of 262,144 bytes 40 ms. The largest resident memory of those three is 4 MiB. The budget for the slowest 1 percent of starts is 50 ms, measured on a quiet machine, and has not been measured yet.

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md). `cargo bench` measures the budgets in [docs/brief.md](docs/brief.md). `tests/lab/run.sh` runs the network and memory checks in a container.

## License

[MIT](LICENSE)
