//! The shared vectors every Tailcove client passes, word for word.

use serde_json::{Map, Value, json};
use tailcove::mask::{SecretKeys, is_secret_key, mask_context, mask_text};

const SECRET_VECTORS: &[(&str, &str)] = &[
    (
        "GET /reset?email=a&token=abc123&x=1",
        "GET /reset?email=a&token=[redacted]&x=1",
    ),
    (
        "level=info db_password=hunter2 user=ada",
        "level=info db_password=[redacted] user=ada",
    ),
    (
        r#"{"user":"ada","password":"hunter 2","ok":true}"#,
        r#"{"user":"ada","password":"[redacted]","ok":true}"#,
    ),
    (r#"{"api_key": 12345, "n": 1}"#, r#"{"api_key": [redacted], "n": 1}"#),
    (r#"{"secret":"a\"b","n":1}"#, r#"{"secret":"[redacted]","n":1}"#),
    ("Authorization: Bearer abc.def", "Authorization: [redacted]"),
    ("Cookie: session=abc; theme=dark", "Cookie: [redacted]; theme=dark"),
    ("X-Api-Key: k_123", "X-Api-Key: [redacted]"),
    (
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG",
        "AWS_SECRET_ACCESS_KEY=[redacted]",
    ),
    ("password: too short", "password: too short"),
    ("max_tokens=300 token_count=12", "max_tokens=300 token_count=12"),
    ("notpassword=1 xpassword", "notpassword=[redacted] xpassword"),
];

const KEY_VECTORS: &[(&str, &str)] = &[
    (
        "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJl.",
        "jwt [key].",
    ),
    ("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0NSJ9.", "[key]"),
    ("key AKIAIOSFODNN7EXAMPLE used", "key [key] used"),
    (
        "sk_live_51Hx2abcDEF123ghiJKL and whsec_abcdefghij1234567890XYZ",
        "[key] and [key]",
    ),
    ("ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789", "[key]"),
    (
        "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ",
        "[key]",
    ),
    ("xoxb-1234567890-abcdefghij", "[key]"),
    ("AIzaSyA1234567890abcdefghijklmnopqrstuv", "[key]"),
    (
        "k=-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nIBAAK\n-----END RSA PRIVATE KEY----- done",
        "k=[key] done",
    ),
    (
        "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----",
        "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----",
    ),
    ("pk_live_51Hx2abcDEF123ghiJKL", "pk_live_51Hx2abcDEF123ghiJKL"),
    (
        "eyJ is not a token, AKIA too short, sk_live_x",
        "eyJ is not a token, AKIA too short, sk_live_x",
    ),
];

const CONTEXT_MESSAGE: &str = "GET /login?token=abc123";
const CONTEXT_IN: &str = r#"{"request":{"headers":{"Authorization":"Bearer abc","Accept":"json"},"cookies":{"sid":"x","theme":"dark"}},"user":{"id":7,"DB_PASSWORD":1234,"has_password":true,"api_key":null},"note":"key sk_live_51Hx2abcDEF123ghiJKL here","max_tokens":300}"#;
const CONTEXT_OUT: &str = r#"{"request":{"headers":{"Authorization":"[redacted]","Accept":"json"},"cookies":"[redacted]"},"user":{"id":7,"DB_PASSWORD":"[redacted]","has_password":true,"api_key":null},"note":"key [key] here","max_tokens":300}"#;

fn none() -> SecretKeys {
    SecretKeys::default()
}

fn object(text: &str) -> Map<String, Value> {
    serde_json::from_str(text).unwrap()
}

#[test]
fn masks_the_value_after_a_secret_key() {
    for (text, expected) in SECRET_VECTORS {
        assert_eq!(mask_text(text, &none()), *expected, "{text}");
    }
}

#[test]
fn masks_credentials_known_by_their_shape() {
    for (text, expected) in KEY_VECTORS {
        assert_eq!(mask_text(text, &none()), *expected, "{text}");
    }
}

#[test]
fn leaves_values_that_are_already_masked() {
    for text in [
        "GET /reset?token=[redacted]&x=1",
        "api_key=[key] next",
        r#"{"password":"[redacted]"}"#,
        "Authorization: [redacted]",
    ] {
        assert_eq!(mask_text(text, &none()), text);
    }
}

#[test]
fn masking_twice_changes_nothing() {
    for text in SECRET_VECTORS
        .iter()
        .chain(KEY_VECTORS)
        .map(|(text, _)| *text)
        .chain([CONTEXT_MESSAGE])
    {
        let once = mask_text(text, &none());
        assert_eq!(mask_text(&once, &none()), once, "{text}");
    }

    let once = mask_context(&object(CONTEXT_IN), &none());
    assert_eq!(mask_context(&once, &none()), once);
}

#[test]
fn knows_keys_that_name_a_secret() {
    for key in [
        "password",
        "DB_PASSWORD",
        "x-api-key",
        "apiKey",
        "aws.secret_access_key",
        "Set-Cookie",
        "csrf_token",
        "client_secret",
        "privateKey",
        "pwd",
        "cookies",
    ] {
        assert!(is_secret_key(key, &none()), "{key}");
    }

    let long = format!("{}password", "x".repeat(57));
    for key in [
        "max_tokens",
        "token_count",
        "password_changed_at",
        "user",
        "secretary",
        "tokens",
        "has_password_reset",
        "",
        "session_id",
        "sessionId",
        &long,
    ] {
        assert!(!is_secret_key(key, &none()), "{key}");
    }
}

#[test]
fn masks_the_shared_context_case() {
    assert_eq!(mask_text(CONTEXT_MESSAGE, &none()), "GET /login?token=[redacted]");
    assert_eq!(mask_context(&object(CONTEXT_IN), &none()), object(CONTEXT_OUT));
}

#[test]
fn walks_arrays_and_masks_their_strings() {
    let context = object(r#"{"args":["token=abc",{"password":"x"},["AKIAIOSFODNN7EXAMPLE",3]]}"#);

    assert_eq!(
        Value::Object(mask_context(&context, &none())),
        json!({"args": ["token=[redacted]", {"password": "[redacted]"}, ["[key]", 3]]})
    );
}

#[test]
fn extra_secret_keys_count_as_whole_names() {
    let extra = SecretKeys::new(["customer_ssn"]);

    assert_eq!(mask_text("customer_ssn=123-45-6789", &extra), "customer_ssn=[redacted]");
    assert_eq!(
        mask_text("Customer-SSN: \"123\"", &extra),
        "Customer-SSN: \"[redacted]\""
    );
    assert_eq!(
        Value::Object(mask_context(&object(r#"{"customer_ssn":"1"}"#), &extra)),
        json!({"customer_ssn": "[redacted]"})
    );
}

#[test]
fn stops_after_a_bounded_value_and_never_splits_a_character() {
    let long = format!("token={}", "é".repeat(400));
    let masked = mask_text(&long, &none());
    assert!(masked.starts_with("token=[redacted]"));

    // A block with no END line is masked for 16 KiB of bytes; the cut lands on a character boundary.
    let pem = format!("-----BEGIN PRIVATE KEY-----{}", "ü".repeat(10_000));
    let masked = mask_text(&pem, &none());
    assert!(masked.starts_with("[key]ü"));
    assert_eq!(masked.chars().filter(|c| *c == 'ü').count(), 10_000 - 16_384 / 2);
}

#[test]
fn a_hostile_line_is_fast() {
    let line = "token=".repeat(50_000) + &"a".repeat(100_000) + &"eyJ".repeat(30_000);
    let started = std::time::Instant::now();
    let _ = mask_text(&line, &none());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}
