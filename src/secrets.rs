//! A short list of secrets that people leave in tutorials and defaults, tried against signatures of your own application.

use hmac::{Hmac, KeyInit};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use crate::model::{Mac, Scheme, Verifier};

pub const LIST: &[&str] = &[
    "",
    "secret",
    "secret-key",
    "secretkey",
    "secret_key",
    "mysecret",
    "my-secret",
    "my_secret",
    "mysecretkey",
    "my-secret-key",
    "supersecret",
    "super-secret",
    "supersecretkey",
    "super-secret-key",
    "super_secret_key",
    "topsecret",
    "top-secret",
    "changeme",
    "change-me",
    "change_me",
    "changeit",
    "change-this",
    "changethis",
    "change-this-secret",
    "change-this-to-something-secret",
    "replace-me",
    "replaceme",
    "default",
    "development",
    "dev",
    "devkey",
    "dev-key",
    "dev-secret",
    "devsecret",
    "test",
    "testing",
    "test-secret",
    "testsecret",
    "testkey",
    "password",
    "passw0rd",
    "pass",
    "admin",
    "administrator",
    "root",
    "letmein",
    "qwerty",
    "12345",
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "abc123",
    "iloveyou",
    "flask",
    "flask-secret",
    "flasksecret",
    "flask-secret-key",
    "flask_secret_key",
    "your-secret-key",
    "your_secret_key",
    "your-secret",
    "yoursecret",
    "your-secret-here",
    "your-256-bit-secret",
    "your-384-bit-secret",
    "your-512-bit-secret",
    "keyboard cat",
    "keyboardcat",
    "express",
    "express-secret",
    "connect",
    "session",
    "session-secret",
    "sessionsecret",
    "session_secret",
    "session-key",
    "sessionkey",
    "cookie",
    "cookie-secret",
    "cookiesecret",
    "cookie_secret",
    "jwt",
    "jwt-secret",
    "jwtsecret",
    "jwt_secret",
    "jwt-secret-key",
    "jwtkey",
    "jwt-key",
    "token",
    "token-secret",
    "tokensecret",
    "signing-key",
    "signingkey",
    "signing_key",
    "salt",
    "key",
    "private",
    "privatekey",
    "hmac",
    "hmac-secret",
    "hmackey",
    "shhhhh",
    "shhh",
    "s3cr3t",
    "s3cret",
    "sekret",
    "sekrit",
    "secr3t",
    "hunter2",
    "unsafe",
    "insecure",
    "django-insecure",
    "django-secret",
    "django-secret-key",
    "djangosecret",
    "SECRET_KEY",
    "secretkey123",
    "secret123",
    "mysecret123",
    "app-secret",
    "appsecret",
    "app_secret",
    "app-key",
    "appkey",
    "api-secret",
    "apisecret",
    "api-key",
    "apikey",
    "please-change-me",
    "please_change_me",
    "not-so-secret",
    "notsecret",
    "not-a-secret",
    "fixme",
    "foo",
    "bar",
    "foobar",
    "foobarbaz",
    "hello",
    "helloworld",
    "hello-world",
    "example",
    "sample",
    "demo",
    "local",
    "localhost",
    "prod",
    "production",
    "staging",
    "welcome",
    "secret1",
    "secret2",
    "thisisasecret",
    "this-is-a-secret",
    "thisismysecret",
    "this_is_my_secret",
    "somesecret",
    "some-secret",
    "somesecretkey",
    "some-secret-key",
    "randomsecret",
    "random-secret",
    "verysecret",
    "very-secret",
    "ultrasecret",
    "itsasecret",
    "its-a-secret",
    "opensesame",
    "trustno1",
    "111111",
    "000000",
    "987654321",
    "a",
    "1",
    "0",
];

pub struct Hit {
    pub shown: String,
    pub length: usize,
}

fn tag<H: hmac::Mac + KeyInit>(key: &[u8], message: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut mac = <H as KeyInit>::new_from_slice(key).ok()?;
    mac.update(message);
    Some(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
}

fn hmac_with(mac: Mac, key: &[u8], message: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    match mac {
        Mac::Sha1 => tag::<Hmac<Sha1>>(key, message),
        Mac::Sha256 => tag::<Hmac<Sha256>>(key, message),
        Mac::Sha384 => tag::<Hmac<Sha384>>(key, message),
        Mac::Sha512 => tag::<Hmac<Sha512>>(key, message),
    }
}

fn hash_with(mac: Mac, data: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(match mac {
        Mac::Sha1 => Sha1::digest(data).to_vec(),
        Mac::Sha256 => Sha256::digest(data).to_vec(),
        Mac::Sha384 => Sha384::digest(data).to_vec(),
        Mac::Sha512 => Sha512::digest(data).to_vec(),
    })
}

fn same(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |difference, (a, b)| difference | (a ^ b))
            == 0
}

const ITSDANGEROUS_SALTS: [&str; 3] = ["cookie-session", "itsdangerous", "itsdangerous.Signer"];
const DJANGO_SALTS: [&str; 5] = [
    "django.core.signing",
    "django.contrib.sessions.backends.signed_cookies",
    "django.contrib.messages",
    "django.core.signing.Signer",
    "django.core.signing.TimestampSigner",
];

/// What `--known-secrets` tries, in words, for the output.
pub const TRIED: &str = "the salts and key derivations that itsdangerous, Flask, Starlette, Django (signing, sessions in cookies, messages, signed cookies named like the cookie) and Express use by default";

fn checks(mac: Mac, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    hmac_with(mac, key, message).is_some_and(|expected| same(&expected, signature))
}

fn matches(verifier: &Verifier, secret: &str) -> bool {
    let key = secret.as_bytes();
    let message = verifier.message.as_slice();
    let mac = verifier.mac;
    let signature: &[u8] = &verifier.signature;
    match verifier.scheme {
        Scheme::Jwt | Scheme::Express => checks(mac, key, message, signature),
        Scheme::Itsdangerous => ITSDANGEROUS_SALTS.iter().any(|salt| {
            let hmac_key = hmac_with(mac, key, salt.as_bytes());
            let mut concatenated = Zeroizing::new(salt.as_bytes().to_vec());
            concatenated.extend_from_slice(b"signer");
            concatenated.extend_from_slice(key);
            let concat_key = hash_with(mac, &concatenated);
            [hmac_key, Some(concat_key)]
                .into_iter()
                .flatten()
                .any(|derived| checks(mac, &derived, message, signature))
        }),
        Scheme::Django => {
            let mut cookie_key = Zeroizing::new(b"django.http.cookies".to_vec());
            cookie_key.extend_from_slice(key);
            let keys: [&[u8]; 2] = [key, &cookie_key];
            let mut salts: Vec<String> =
                DJANGO_SALTS.iter().map(|salt| (*salt).to_owned()).collect();
            if let Some(name) = verifier.name.as_deref() {
                salts.push(name.to_owned());
                salts.push(format!("django.http.cookies.v2:0:{name}"));
            }
            salts.iter().any(|salt| {
                keys.iter().any(|secret_key| {
                    let mut material = Zeroizing::new(format!("{salt}signer").into_bytes());
                    material.extend_from_slice(secret_key);
                    let derived = hash_with(mac, &material);
                    checks(mac, &derived, message, signature)
                })
            })
        }
    }
}

fn masked(secret: &str) -> String {
    let length = secret.chars().count();
    match length {
        0 => "an empty secret".to_owned(),
        1 => "*".to_owned(),
        _ => {
            let first: String = secret.chars().take(1).collect();
            format!("{first}{}", "*".repeat(length - 1))
        }
    }
}

pub fn try_known(verifier: &Verifier) -> Option<Hit> {
    LIST.iter()
        .find(|secret| matches(verifier, secret))
        .map(|secret| Hit {
            shown: masked(secret),
            length: secret.chars().count(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flask(secret: &str) -> Verifier {
        let message = b"eyJhIjoxfQ.azKJOA".to_vec();
        let derived = hmac_with(Mac::Sha1, secret.as_bytes(), b"cookie-session").unwrap();
        let signature = hmac_with(Mac::Sha1, &derived, &message).unwrap();
        Verifier {
            scheme: Scheme::Itsdangerous,
            mac: Mac::Sha1,
            message: Zeroizing::new(message),
            signature,
            name: None,
        }
    }

    #[test]
    fn finds_a_listed_secret_and_hides_it() {
        let listed = LIST
            .iter()
            .copied()
            .find(|secret| secret.len() == 8 && secret.starts_with("change"))
            .unwrap();
        let hit = try_known(&flask(listed)).unwrap();
        assert_eq!((hit.shown.as_str(), hit.length), ("c*******", 8));
    }

    #[test]
    fn does_not_find_an_unlisted_one() {
        let own: String = std::iter::repeat_n('k', 40).collect();
        assert!(try_known(&flask(&own)).is_none());
    }

    #[test]
    fn a_list_without_duplicates() {
        let mut sorted = LIST.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), LIST.len());
    }
}
