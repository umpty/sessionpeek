# Brief

| Field | Value |
|---|---|
| Size | tool |
| Blueprint | [security-tool.md](https://github.com/umpty/handbook/blob/main/blueprints/security-tool.md) and [cli.md](https://github.com/umpty/handbook/blob/main/blueprints/cli.md) |
| Stack | rust |
| Owner | ssl |

## Problem

A developer has a session cookie or token of their own application and wants to know what it is. Is it only an id, or does it hold data? Can others read that data, and what personal data is in it? Who signed it, how long does it live, and which of the faults that bring down sessions are in it: no signature, a time written in milliseconds, a secret from a tutorial, an object that the server loads back, a Set-Cookie line without HttpOnly or Secure. Existing tools answer a part of this for one format, take the value as an argument, and print everything they read. Pasting a live token into a web page to find out is what people do when there is nothing better, and what this tool is there to prevent.

## Users

Developers and testers of web applications, on their own machine, with a cookie or token from their own application or test system. They know what a cookie is. They do not remember how Flask, Django, Rails or Phoenix write theirs.

## Prior art

Run on 2026-12-28 and 2026-12-29 in containers, on cookies and tokens made by the real frameworks with keys of our own (`tests/generate`). The last two were read, not run.

| Tool | Used or read | Gets right | Gets wrong | We take |
|---|---|---|---|---|
| badsecrets 1.3.0 | Used, on a Flask cookie | Knows the cookies of about 15 frameworks and tries known secrets | Names the product, says "no vulnerability" when its list has no match, and does not read the content. The value is an argument | The idea of a built-in list of weak secrets, for the formats that can be checked |
| jwt_tool 2.3.0 | Used, on a JWT | Decodes and marks the times | JWT only. The value is an argument. Prints the whole payload, an email address included. Needs a configuration file made on the first run | Showing times in words |
| jwtlint 0.2.0 (PyPI) | Used, on a JWT and on a Flask cookie | Offline, findings with a severity | JWT only: it stops with an error on a Flask cookie. Its one finding for a token with six claims was that it was expired. The value is an argument. Prints the whole payload | Findings with identifiers and a severity |
| jwt-hack 2.6.0 | Read | Decodes, checks, tries secrets, can also make attacks | Made for attacking, the value is an argument | Nothing: it forges, this tool never does |
| CyberChef 11.7.0 | Read | Decodes everything offline | You have to know what the value is. It lives in a web page, where pasting a live value is the habit that we want to end | Nothing |

None of them recognises the format by itself across frameworks, says in words who can read the value and what is personal in it, judges the line in which the cookie was set, or keeps the value out of the process list and out of the output.

## What makes this one worth using

1. It recognises the format by itself: JWT, JWE, Flask and itsdangerous, Django, Express, Rails, Laravel, Phoenix, ASP.NET Core, serialized Java, Python and PHP objects, JSON in base64, and it answers in words: signed or encrypted, readable by whom, made when and valid until when, what is personal in it. A format that is only a guess is called a guess, and when two fit it lists both.
2. It judges the Set-Cookie line together with the value, and it names what cannot be seen from the value: whether the server checks the signature at all, whether it enforces the time, whether sign out ends the session.
3. The value is treated as a secret: read from standard input, a file or a question that shows nothing, never from an argument, never printed whole, never written, overwritten in memory when it is done, and the program contains no code to open a network connection.

## Stack

Rust: one static binary for people who are not going to install a language runtime to look at a cookie, instant start, and bounded work on hostile input ([stack.md](https://github.com/umpty/handbook/blob/main/stack.md)). Not a web page: people must not get used to pasting live tokens into pages. Python was ruled out because of the one binary.

## Scope

- Reads one value, or one Set-Cookie, Cookie or Authorization line, or a response with several, from standard input, a file or a hidden question on a terminal.
- Recognises the formats above, shows what is readable with personal data cut down and credentials hidden, times in words, and findings with a fixed identifier and a severity: `weak` is certain from what is visible and changes the exit code, `note` does not.
- Judges the Set-Cookie line: Secure, HttpOnly, SameSite, the `__Host-` and `__Secure-` prefixes, Domain, lifetime, size.
- For values that are only an id: length, characters, the most bits it could hold, and patterns.
- `--known-secrets` tries a list of 176 secrets that are left in tutorials against the signature of itsdangerous values, Django, Express and HS256, HS384 and HS512 tokens, with the default salts of those libraries, for your own application only. A found secret is shown masked, and proves the format.
- By default the content of a value is shown as kinds and lengths. `--reveal` shows the content, cut down.
- `--json`, one object per value, documented in `--help`.
- Linux and macOS.

## Non goals

- Forging, changing, re-signing or sending tokens, cracking with word lists, talking to a server.
- Telling whether the server really checks anything: it says that it does not know.
- JWT algorithm attacks, key confusion tests, a web page, a library for other programs.
- Windows, see Deviations.

## Updates

One command installs and updates it on Linux and macOS, with the umpty installer or Homebrew. Nothing is stored between runs, so there is nothing to migrate. The built-in list and the formats grow with the releases.

## Budgets

On the reference machine, an Apple M4 Max. `cargo bench` runs the measurements and fails when one is exceeded.

| Budget | Target | Measured by |
|---|---|---|
| Start, 99th percentile of 200 runs of `--version`, on a quiet machine | under 50 ms | `benches/budgets.rs` |
| One cookie with `--known-secrets`, 99th percentile of 200 runs | under 50 ms | `benches/budgets.rs` |
| A zlib bomb of 100 MiB, JSON nested 150,000 deep and the largest input, best of five | under 1 s each | `benches/budgets.rs` |
| Resident memory on those three | under 50 MiB | `benches/budgets.rs` |

## Entry points

| Input | Defended against |
|---|---|
| Arguments | Any argument that is not an option is refused without being repeated, because it may be the value. Error messages never repeat an argument, an option value or a file name |
| Standard input and a file | At most 262,144 bytes, read straight into one buffer that is overwritten when the program is done. Not text, a NUL byte and more than 64 values are refused. A line that is not a Set-Cookie, Cookie or Authorization line is not read when the input holds one that is |
| The terminal question | Echo, line editing by the terminal and the line limit of the terminal are switched off while it waits. The paste is read until the terminal has been silent for 0.5 seconds (3 seconds inside a marked paste that holds a control-D), so that a paste of several lines is not split between this program and the shell, and what is left is thrown away before the terminal is given back. Ctrl-C cancels with 130 |
| The value itself | Cut into items, URL encoding undone at most twice, then every reader parses strictly and with limits: JSON at most 48 deep and 20,000 entries, Erlang terms at most 16 deep and 4,000 terms, zlib output at most 1 MiB, counts checked against the bytes that are left before anything is allocated. A value that is a serialized Java or Python object, or Ruby Marshal data, is recognised by its first bytes and never loaded. Nothing in a value is run, evaluated or fetched: a `jku` or `x5u` header is only reported |
| Output | Every line goes through one cleaner: only printable ASCII leaves, everything else is written as `\u{...}`, so a name with escape codes, a line break or invisible characters cannot fool the reader. The JSON is ASCII too |
| Secrets in output | Nothing of a value is printed, also not a key id: fields show their kind and length. With `--reveal` strings in a payload are cut down: an email address keeps its first letter and its domain, names and addresses keep one letter, anything that looks like a key or a token, or sits under a name such as password, token, sid or csrf, is replaced by its length. Nothing of the value itself is printed, and a secret from the built-in list is printed masked |
| The process | No core dump (the limit is set to zero), a panic prints its place and nothing else, no log, no file is written and no configuration file is read |

Out of scope: the terminal, the pipe and the kernel keep their own copies of what is typed or piped, and the program cannot overwrite those. Memory that the operating system swapped out. A process that can read the memory of this one.

## Choices

- **Refused, not warned.** A value as an argument is refused with an explanation: a warning would have printed it already to the process list and the shell history.
- **Weak and note.** Only what is certain from what is visible changes the exit code: no signature, a time that never ends, a known secret, a serialized object, a missing Secure or HttpOnly in the Set-Cookie line, a short or patterned id. Advice that nearly every real project fails, such as a missing SameSite or a name without a prefix, is a note.
- **Confidence.** A format is certain when its structure and the content inside it check out, likely when only the structure does, and a guess when the shape alone fits. A Django signed text and an itsdangerous value without a readable payload are guesses: a random string of the same shape looks the same.
- **A hand written JSON reader.** It keeps repeated names, which programs read differently, and it stops at fixed limits.
- **Names of cookies.** A name is printed when the line says that it is one. In a bare `a=b` it is only printed when it is a common cookie name, because it may be the first piece of a value.
- **Not every cookie is a session.** A whole Cookie header or response holds `theme=dark` and `_ga=...` next to the session. A value that no format fits, under a name that does not look like a session, gets notes where a session cookie would get weak points. A line that deletes a cookie or has no value is not judged, because its flags do not matter.
- **Not judged is not fine.** `0 weak points` is only said when the format is known for certain. Otherwise the answer says `not judged` and the exit code is 4, so that a value that was not understood cannot pass as one that was checked. A cookie whose name does not say that it is a session is judged as one that is not.
- **Kinds and lengths, not content.** Content that is shown is a copy of what the user wanted to keep away from the screen. The user asks for it with `--reveal`.
- **Time.** `--at` judges as of a given time, so that results do not depend on the clock.

## Deviations

- **No Windows build.** The question without echo and the core dump limit use the terminal and process interfaces of Linux and macOS. The program does not compile elsewhere.
- **Exit code 1 means a weak point, not a fault of the run**, and 3 means that nothing could be read, as the interface document asks for tools that judge.
- **No SARIF and no scheduler.** It reads one value and opens nothing, so there is no scope to enforce, no rate to limit and no files to point at.

## Done

- 1,000 cookies and tokens made by Flask, itsdangerous, Django, PyJWT, Express, Rails, Laravel, Phoenix, ASP.NET Core and the Java and Python serializers are recognised, each as what it is, and their content equals what the framework put in.
- 1,000 random values of the shapes of those formats are named by no format.
- A marker value in every flow, with errors, shows up in no output and no file, and a test fails when the check is taken out.
- A Linux container with no network and a trace of every network call of every flow shows none, and the trace shows a connection that is made on purpose.
- A search of the memory of the process at its exit, in eight cases, finds neither the value nor its decoded parts, and finds them in a build where the overwriting is taken out. Done on Linux only.
- The zlib bomb, the deep JSON and the largest input are answered within the budgets.
- Every option, exit code and JSON field is documented and has a test.
