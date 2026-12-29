# Findings

Every finding has a fixed identifier, a severity and a text. The identifier and the severity do not change within a major version, the text may. `weak` is certain from what is visible and gives exit code 1. `note` is advice and never changes the exit code. For a value that is not known to be a session cookie, a `weak` finding is given as a `note` that starts with `if this is a session cookie`.

| Identifier | Severity | Meaning |
|---|---|---|
| SP-BASIC | weak | An `Authorization: Basic` line: the user name and the password in base64 |
| SP-COOKIE-DOMAIN | note | `Domain` is set, so every subdomain gets the cookie |
| SP-COOKIE-HTTPONLY | weak | `HttpOnly` is missing |
| SP-COOKIE-HTTPONLY-CSRF | note | `HttpOnly` is missing on a cookie named like a CSRF cookie, which scripts are meant to read |
| SP-COOKIE-LIFETIME | note | The browser keeps the cookie for more than 30 days |
| SP-COOKIE-PREFIX | note | The name has no `__Host-` prefix |
| SP-COOKIE-PREFIX-BROKEN | weak | The name starts with `__Host-` or `__Secure-` and the line breaks its rules, so browsers refuse it |
| SP-COOKIE-SAMESITE | note | `SameSite` is missing |
| SP-COOKIE-SAMESITE-NONE | note | `SameSite=None` |
| SP-COOKIE-SAMESITE-NONE-INSECURE | weak | `SameSite=None` without `Secure`, which browsers refuse |
| SP-COOKIE-SAMESITE-VALUE | note | `SameSite` has a value that is not Strict, Lax or None |
| SP-COOKIE-SECURE | weak | `Secure` is missing |
| SP-COOKIE-SIZE | weak | Name and value are more than 4096 bytes |
| SP-DJANGO-SHA1 | note | A Django value signed with SHA1 |
| SP-ID-MODEST | note | An id that holds at most 64 to 127 bits |
| SP-ID-PATTERN | weak | An id that repeats itself or counts up |
| SP-ID-SHORT | weak | An id that holds at most 63 bits |
| SP-ID-TIME | weak | An id of digits that is a Unix time of the last years |
| SP-ID-UUID-NIL | weak | A UUID of zeros or of one digit repeated |
| SP-ID-UUID-TIME | weak | A version 1 or 2 UUID, made of the time and the machine |
| SP-ID-UUID-V7 | note | A version 7 UUID, which starts with the time |
| SP-ID-UUID-VERSION | note | A UUID of another version than 1, 2, 4 or 7 |
| SP-ITSDANGEROUS-OLD | note | Written by an itsdangerous older than 1.1 |
| SP-JAVA-SERIALIZED | weak | A serialized Java object |
| SP-JWE-RSA1_5 | note | A JWE that wraps its key with RSA1_5 |
| SP-JWT-ALG-UNKNOWN | note | An algorithm that is not a registered one |
| SP-JWT-CRIT | note | The header has `crit` |
| SP-JWT-DUP | weak | A name occurs twice in one object |
| SP-JWT-ENCODING | note | Base64 with `+`, `/` or `=` instead of base64url |
| SP-JWT-EXP-MS | weak | `exp` is so large that the token never ends, as when milliseconds are written |
| SP-JWT-EXP-TYPE | weak | `exp` is not a number |
| SP-JWT-KEYREF | note | The header names a key address (`jku`, `x5u`) or carries a key (`jwk`, `x5c`) |
| SP-JWT-KID | note | The key id holds characters used in paths and queries |
| SP-JWT-LONG | note | The token lives for more than a day |
| SP-JWT-NO-EXP | note | No `exp` claim |
| SP-JWT-NO-ISS-AUD | note | No `iss` or no `aud` claim |
| SP-JWT-NO-SIG | weak | The signature is empty or not valid base64url, and the algorithm is not `none` |
| SP-JWT-NO-TYP | note | No `typ` in the header |
| SP-JWT-NO-ALG | weak | The header names no algorithm, or a null one |
| SP-JWT-NONE | weak | The algorithm is `none`, in any spelling |
| SP-JWT-SHARED-SECRET | note | An HMAC algorithm: one shared secret signs and checks |
| SP-JWT-SIG-SHORT | note | An HMAC signature that is not as long as the algorithm makes it |
| SP-MARSHAL | weak | Ruby Marshal data, as a guess |
| SP-PHP-OBJECT | weak | A serialized PHP object |
| SP-PICKLE | weak | A pickled Python object |
| SP-RAILS-CBC | note | The older AES-CBC form of a Rails cookie |
| SP-RAILS-MARSHAL | note | A signed Rails cookie that holds Ruby Marshal data |
| SP-REMEMBER-MD5 | weak | A remember-me cookie of Spring Security with an MD5 hash |
| SP-REMEMBER-TOKEN | note | A remember-me cookie that works until its end time and cannot be taken back one by one |
| SP-READABLE-PERSONAL | note | Personal data in a value that anybody holding it can read |
| SP-UNSIGNED-READABLE | weak | Text, JSON or a PHP array that anybody can read, in which no signature was recognised |
| SP-SECRET-KNOWN | weak | The signing secret is in the list of `--known-secrets` |
