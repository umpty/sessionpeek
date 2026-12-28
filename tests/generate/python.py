import base64, json, pickle, random, time, uuid, zlib, sys, os

OUT = sys.argv[1]
rng = random.Random(42)
NAMES = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]
ROLES = ["admin", "user", "editor", "guest"]


def payload(i):
    n = NAMES[i % len(NAMES)]
    data = {"user_id": 1000 + i, "email": f"{n}{i}@example.com", "role": ROLES[i % 4]}
    if i % 3 == 0:
        data["cart"] = [rng.randint(1, 99) for _ in range(i % 7)]
    if i % 5 == 0:
        data["csrf_token"] = base64.urlsafe_b64encode(rng.randbytes(24)).decode()
    if i % 7 == 0:
        data["_flashes"] = [("message", f"hello {n}")]
    if i % 11 == 0:
        data["note"] = "x" * 900
    return data


def write(name, rows):
    with open(os.path.join(OUT, name + ".jsonl"), "w") as f:
        for row in rows:
            f.write(json.dumps(row, sort_keys=True, default=lambda value: value.decode()) + "\n")  # lgtm[py/clear-text-storage-sensitive-data]


def flask_rows():
    from flask import Flask
    from flask.sessions import SecureCookieSessionInterface
    rows = []
    for i in range(100):
        secret = "secret" if i % 10 == 0 else f"fake-flask-key-{i}"
        app = Flask(__name__)
        app.secret_key = secret
        s = SecureCookieSessionInterface().get_signing_serializer(app)
        data = payload(i)
        value = s.dumps(data)
        back, stamp = s.loads(value, return_timestamp=True)
        rows.append({"format": "flask", "value": value, "secret": secret,
                     "payload": json.loads(json.dumps(back)), "issued": int(stamp.timestamp()),
                     "compressed": value.startswith(".")})
    return rows


def old_itsdangerous_rows():
    import itsdangerous
    rows = []
    for i in range(10):
        s = itsdangerous.URLSafeTimedSerializer(f"old-key-{i}", salt="cookie-session")
        value = s.dumps(payload(i))
        back, stamp = s.loads(value, return_timestamp=True)
        rows.append({"format": "flask", "value": value, "secret": f"old-key-{i}",
                     "payload": back, "issued": int(stamp.replace(tzinfo=__import__('datetime').timezone.utc).timestamp()),
                     "version": "0.24"})
    return rows


def django_rows():
    import django
    from django.conf import settings
    settings.configure(SECRET_KEY="placeholder", DEFAULT_HASHING_ALGORITHM="sha256")
    django.setup()
    from django.core import signing
    from django.http import HttpResponse
    from django.test import override_settings
    rows = []
    for i in range(100):
        secret = "secret" if i % 10 in (0, 5) else f"fake-django-key-{i}"
        data = payload(i)
        data["flashes"] = None
        data.pop("_flashes", None)
        with override_settings(SECRET_KEY=secret):
            salt = "django.contrib.sessions.backends.signed_cookies" if i % 2 else "django.core.signing"
            value = signing.dumps(data, salt=salt, compress=(i % 11 == 0))
            if i % 4 == 0:
                value = signing.TimestampSigner(key=secret, salt=salt).sign_object(data, compress=False)
            stamp = int(time.time())
            rows.append({"format": "django", "value": value, "secret": secret, "salt": salt,
                         "payload": json.loads(json.dumps(data)), "issued_near": stamp})
    plain = []
    for i in range(10):
        with override_settings(SECRET_KEY=f"fake-django-key-{i}"):
            r = HttpResponse()
            r.set_signed_cookie("pref", f"dark-{i}", salt="pref")
            plain.append({"format": "django-plain", "value": r.cookies["pref"].value,
                          "secret": f"fake-django-key-{i}", "text": f"dark-{i}", "issued_near": int(time.time())})
    with override_settings(SECRET_KEY="secret"):
        for i in range(10):
            signer = signing.TimestampSigner(key="secret", salt="django.core.signing", algorithm="sha1")
            value = signer.sign_object(payload(i))
            rows.append({"format": "django", "value": value, "secret": "secret", "salt": "django.core.signing",
                         "payload": json.loads(json.dumps(payload(i))), "issued_near": int(time.time()),
                         "algorithm": "sha1"})
    return rows, plain


def known_rows():
    import itsdangerous
    from itsdangerous import TimestampSigner, URLSafeTimedSerializer
    import django
    from django.conf import settings
    from django.core import signing
    from django.test import override_settings

    rows = []
    secret = "secret"
    body = json.dumps({"user": "alice@example.com", "n": 1})
    std = base64.b64encode(body.encode()).decode()
    url = base64.urlsafe_b64encode(body.encode()).decode().rstrip("=")
    rows.append({"kind": "itsdangerous default serializer", "value": URLSafeTimedSerializer(secret).dumps({"a": 1}), "found": True})
    rows.append({"kind": "itsdangerous TimestampSigner on url safe base64", "value": TimestampSigner(secret).sign(url).decode(), "found": True})
    rows.append({"kind": "starlette session", "value": TimestampSigner(secret).sign(std).decode(), "found": True})
    rows.append({"kind": "itsdangerous own salt", "value": URLSafeTimedSerializer(secret, salt="my-own-salt").dumps({"a": 1}), "found": False})
    rows.append({"kind": "itsdangerous pickle", "value": URLSafeTimedSerializer(secret, serializer=pickle).dumps({"a": 1}), "found": True})
    rows.append({"kind": "flask cookie-session salt", "value": URLSafeTimedSerializer(secret, salt="cookie-session", signer_kwargs={"key_derivation": "hmac", "digest_method": __import__("hashlib").sha1}).dumps({"a": 1}), "found": True})
    with override_settings(SECRET_KEY=secret):
        rows.append({"kind": "django TimestampSigner default salt", "value": signing.TimestampSigner().sign_object({"a": 1}), "found": True})
        rows.append({"kind": "django dumps default salt", "value": signing.dumps({"a": 1}), "found": True})
        rows.append({"kind": "django dumps own salt", "value": signing.dumps({"a": 1}, salt="my-own-salt"), "found": False})
        rows.append({"kind": "django messages cookie", "value": signing.get_cookie_signer(salt="django.contrib.messages").sign_object(["m"], compress=False), "found": True})
        from django.http import HttpResponse
        response = HttpResponse()
        response.set_signed_cookie("pref", "dark")
        rows.append({"kind": "django signed cookie", "value": response.cookies["pref"].value, "name": "pref", "found": True})
        rows.append({"kind": "django session cookie salt", "value": signing.dumps({"a": 1}, salt="django.contrib.sessions.backends.signed_cookies"), "found": True})
    return rows


def jwt_rows():
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa, ec
    rows = []
    now = int(time.time())
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    algs = ["HS256", "HS384", "HS512", "RS256", "ES256"]
    for i in range(100):
        alg = algs[i % 5]
        secret = "secret" if (i % 5 < 3 and i % 10 < 3) else f"fake-jwt-key-{i}-with-enough-length-for-hmac"
        claims = {"sub": f"user{i}@example.com", "name": NAMES[i % 8], "admin": i % 2 == 0,
                  "iat": now - 60, "exp": now + 3600 * (i % 24 + 1), "iss": "https://issuer.example", "aud": "api"}
        if i % 6 == 0:
            del claims["aud"]
        key = {"HS": secret, "RS": rsa_key, "ES": ec_key}[alg[:2]]
        headers = {"typ": "JWT"} if i % 3 else None
        value = jwt.encode(claims, key, algorithm=alg, headers=headers)
        rows.append({"format": "jwt", "value": value, "secret": secret if alg[:2] == "HS" else None,
                     "alg": alg, "payload": claims, "header": jwt.get_unverified_header(value)})
    for i in range(5):
        claims = {"sub": f"u{i}", "exp": now + 100}
        value = jwt.encode(claims, None, algorithm="none")
        rows.append({"format": "jwt", "value": value, "secret": None, "alg": "none", "payload": claims,
                     "header": jwt.get_unverified_header(value)})
    claims = {"sub": "ms", "exp": (now + 3600) * 1000}
    value = jwt.encode(claims, "x" * 40, algorithm="HS256")
    rows.append({"format": "jwt", "value": value, "secret": None, "alg": "HS256", "payload": claims,
                 "header": jwt.get_unverified_header(value), "note": "exp in milliseconds"})
    return rows


def jwe_rows():
    from jwcrypto import jwk, jwe
    rows = []
    key = jwk.JWK.generate(kty="oct", size=256)
    for i in range(10):
        token = jwe.JWE(json.dumps({"sub": f"u{i}", "email": f"u{i}@example.com"}).encode(),
                        json.dumps({"alg": "A256KW", "enc": "A128CBC-HS256", "kid": f"k{i}"}))
        token.add_recipient(key)
        value = token.serialize(compact=True)
        rows.append({"format": "jwe", "value": value, "header": {"alg": "A256KW", "enc": "A128CBC-HS256", "kid": f"k{i}"}})
    return rows


def pickle_rows():
    rows = []
    for proto in range(0, 6):
        for i in range(4):
            raw = pickle.dumps(payload(i), protocol=proto)
            rows.append({"format": "pickle", "value": base64.b64encode(raw).decode(), "protocol": proto})
            rows.append({"format": "pickle", "value": base64.urlsafe_b64encode(raw).decode().rstrip("="), "protocol": proto})
    return rows


def hand_rows():
    rows = []
    def b64(b): return base64.urlsafe_b64encode(b).decode().rstrip("=")
    h = b64(b'{"alg":"HS256","alg":"none","typ":"JWT"}')
    p = b64(b'{"sub":"a","sub":"admin","exp":4102444800}')
    rows.append({"format": "jwt", "value": f"{h}.{p}.{b64(b'x'*32)}", "note": "duplicate names", "alg": "none-duplicate"})
    return rows


if __name__ == "__main__":
    if len(sys.argv) > 2:
        write("flask-old", old_itsdangerous_rows())
        sys.exit(0)
    write("flask", flask_rows())
    d, plain = django_rows()
    write("django", d)
    write("django-plain", plain)
    write("known", known_rows())
    write("jwt", jwt_rows() + hand_rows())
    write("jwe", jwe_rows())
    write("pickle", pickle_rows())
    print("written")
