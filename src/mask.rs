//! Masks secrets in a log line before it leaves the process, with the same rules and placeholders the
//! Tailcove server and the other Tailcove clients use:
//!
//! - a value under a key that names a secret (`password`, `api_key`, `Authorization`, `cookies` and so
//!   on) becomes `[redacted]`;
//! - in text, the value after such a key (`token=abc`, `"password": "x"`, `Authorization: Bearer abc`)
//!   becomes `[redacted]`;
//! - credentials known by their shape (JWTs, AWS access key ids, Stripe, GitHub, Slack and Google keys,
//!   private key blocks) become `[key]`.
//!
//! Every scan is a single pass with bounded look-ahead, so a hostile line can't make it slow, and each
//! one starts with a cheap substring check so the common line that holds nothing secret is returned
//! untouched.

use std::collections::HashSet;

use serde_json::{Map, Value};

/// What a secret value becomes.
pub const REDACTED: &str = "[redacted]";
/// What a credential known by its shape becomes.
pub const KEY: &str = "[key]";
/// The message sent when masking itself failed; the context is sent empty.
pub const MASKING_FAILED: &str = "[redacted: masking failed]";
/// Containers nested deeper than this are sent as they are.
pub const MAX_DEPTH: usize = 32;

const MAX_KEY: usize = 64;
const MAX_SECRET: usize = 512;
const MAX_RUN: usize = 4096;
const MAX_PEM: usize = 16384;
const PEM_BEGIN: &str = "-----BEGIN ";

/// Key names (lower case, without `-`, `_`, `.` and spaces) that hold a secret whole.
const SECRET_NAMES: &[&str] = &[
    "pwd",
    "pass",
    "passphrase",
    "auth",
    "cookies",
    "setcookie",
    "jwt",
    "credentials",
    "credential",
    "dsn",
    "connectionstring",
];

/// Key names ending in one of these hold a secret: `db_password`, `x-api-key`, `csrf_token`.
const SECRET_SUFFIXES: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "privatekey",
    "secretkey",
    "accesskey",
    "secretaccesskey",
    "authorization",
    "cookie",
    "signature",
];

/// Headers that carry a credential, whose value is taken after a bare `Name: `.
const CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "proxyauthorization",
    "cookie",
    "setcookie",
    "xapikey",
    "apikey",
    "xauthtoken",
];

/// A key that names a secret holds one of these (case aside); text with none of them has nothing for
/// the secrets pass.
const SECRET_HINTS: &[&str] = &[
    "pass",
    "pwd",
    "secret",
    "token",
    "key",
    "auth",
    "cookie",
    "jwt",
    "session",
    "credential",
    "dsn",
    "connection",
    "signature",
];

/// Every credential shape starts with one of these; text with none of them has nothing for the keys pass.
const KEY_PREFIXES: &[&str] = &[
    "eyJ",
    "AKIA",
    "ASIA",
    "AGPA",
    "AIDA",
    "AROA",
    "ANPA",
    "ANVA",
    "AIPA",
    "AIza",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "whsec_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "xox",
];

const AWS_PREFIXES: &[&str] = &["AKIA", "ASIA", "AGPA", "AIDA", "AROA", "ANPA", "ANVA", "AIPA"];

/// Prefix and the fewest alphanumerics that must follow it.
const PREFIXED_KEYS: &[(&str, usize)] = &[
    ("sk_live_", 10),
    ("sk_test_", 10),
    ("rk_live_", 10),
    ("rk_test_", 10),
    ("whsec_", 20),
    ("ghp_", 30),
    ("gho_", 30),
    ("ghu_", 30),
    ("ghs_", 30),
    ("ghr_", 30),
];

/// Extra key names to treat as secret, normalized.
#[derive(Debug, Clone, Default)]
pub struct SecretKeys(HashSet<String>);

impl SecretKeys {
    /// Normalizes each name like the server does (case, `-`, `_`, `.` and spaces ignored) and drops
    /// empty ones.
    pub fn new<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self(
            names
                .into_iter()
                .map(|name| normalize_key(name.as_ref()))
                .filter(|name| !name.is_empty())
                .collect(),
        )
    }

    fn contains(&self, name: &str) -> bool {
        self.0.contains(name)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Lower case, without `-`, `_`, `.` and spaces: `X-Api-Key` becomes `xapikey`.
pub fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(|c| !matches!(c, '-' | '_' | '.' | ' '))
        .flat_map(char::to_lowercase)
        .collect()
}

/// Whether a key names a secret, compared without case, `-`, `_`, `.` or spaces against whole names
/// and endings: `DB_PASSWORD`, `x-api-key` and `Set-Cookie` count, `max_tokens` and
/// `password_changed_at` don't. `extra` holds names that count as whole names too.
pub fn is_secret_key(key: &str, extra: &SecretKeys) -> bool {
    if key.is_empty() || key.chars().count() > MAX_KEY {
        return false;
    }

    let name = normalize_key(key);

    SECRET_NAMES.contains(&name.as_str())
        || SECRET_SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
        || extra.contains(&name)
}

/// Runs the keys pass, then the secrets pass, over one piece of text.
pub fn mask_text(text: &str, extra: &SecretKeys) -> String {
    if text.is_empty() {
        return String::new();
    }

    secrets(&keys(text), extra)
}

/// Returns a masked copy of a context map. A secret key loses its whole value (a nested object or
/// array too) unless the value is null or a bool, and every other string goes through [`mask_text`].
pub fn mask_context(context: &Map<String, Value>, extra: &SecretKeys) -> Map<String, Value> {
    walk_map(context, 1, extra)
}

fn walk_map(node: &Map<String, Value>, depth: usize, extra: &SecretKeys) -> Map<String, Value> {
    node.iter()
        .map(|(key, value)| {
            let masked = if !value.is_null() && !value.is_boolean() && is_secret_key(key, extra) {
                Value::String(REDACTED.to_owned())
            } else {
                mask_value(value, depth, extra)
            };

            (key.clone(), masked)
        })
        .collect()
}

fn mask_value(value: &Value, depth: usize, extra: &SecretKeys) -> Value {
    match value {
        Value::String(text) => Value::String(mask_text(text, extra)),
        Value::Object(_) | Value::Array(_) if depth >= MAX_DEPTH => value.clone(),
        Value::Object(map) => Value::Object(walk_map(map, depth + 1, extra)),
        Value::Array(items) => Value::Array(items.iter().map(|item| mask_value(item, depth + 1, extra)).collect()),
        _ => value.clone(),
    }
}

const fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
}

/// The smallest char boundary at or after `index`.
fn ceil_boundary(text: &str, index: usize) -> usize {
    let mut index = index.min(text.len());
    while !text.is_char_boundary(index) {
        index += 1;
    }
    index
}

fn find(bytes: &[u8], needle: &[u8], from: usize, to: usize) -> Option<usize> {
    let to = to.min(bytes.len());
    if from >= to || to - from < needle.len() {
        return None;
    }

    bytes[from..to]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|position| from + position)
}

fn starts_with_at(bytes: &[u8], at: usize, prefix: &str) -> bool {
    bytes.get(at..).is_some_and(|rest| rest.starts_with(prefix.as_bytes()))
}

/// `key=value`, `"key": "value"` and `Authorization: value` where the key names a secret.
fn secrets(text: &str, extra: &SecretKeys) -> String {
    if !has_secret_hint(text, extra) {
        return text.to_owned();
    }

    let bytes = text.as_bytes();
    let length = bytes.len();
    let mut out = String::new();
    let mut changed = false;
    let mut offset = 0;
    let mut i = 0;

    while i < length {
        let Some(start) = (i..length).find(|&k| is_word(bytes[k])) else {
            break;
        };
        let mut end = start;
        while end < length && is_word(bytes[end]) {
            end += 1;
        }
        i = end;

        if end - start > MAX_KEY {
            continue;
        }

        let key = &text[start..end];
        if !is_secret_key(key, extra) {
            continue;
        }

        let key_quote = (start > 0 && matches!(bytes[start - 1], b'"' | b'\'')).then(|| bytes[start - 1]);
        let mut j = end;

        if let Some(quote) = key_quote
            && j < length
            && bytes[j] == quote
        {
            j += 1;
        }

        while j < length && bytes[j] == b' ' {
            j += 1;
        }

        if j >= length || (bytes[j] != b'=' && bytes[j] != b':') {
            continue;
        }

        let colon = bytes[j] == b':';
        j += 1;

        while j < length && bytes[j] == b' ' {
            j += 1;
        }

        let quote = (j < length && matches!(bytes[j], b'"' | b'\'')).then(|| bytes[j]);
        let header = CREDENTIAL_HEADERS.contains(&normalize_key(key).as_str());

        // A colon in prose ("password: too short") is not a value; JSON, quoted values and credential
        // headers are.
        if colon && key_quote.is_none() && quote.is_none() && !header {
            continue;
        }

        let value_start = if quote.is_some() { j + 1 } else { j };

        // Already masked (by an earlier pass): left exactly as it is, so masking twice changes nothing.
        if starts_with_at(bytes, value_start, REDACTED) {
            i = i.max(value_start + REDACTED.len());
            continue;
        }
        if starts_with_at(bytes, value_start, KEY) {
            i = i.max(value_start + KEY.len());
            continue;
        }

        let mut value_end = if let Some(quote) = quote {
            quoted_end(bytes, value_start, quote)
        } else {
            let mut value_end = value_start;

            if header {
                // A header's scheme word ("Bearer abc", "Basic abc") goes with its credential.
                let scheme = bytes
                    .get(value_start..(value_start + 7).min(length))
                    .unwrap_or_default();
                if scheme.len() >= 7 && scheme[..7].eq_ignore_ascii_case(b"bearer ") {
                    value_end += 7;
                } else if scheme.len() >= 6 && scheme[..6].eq_ignore_ascii_case(b"basic ") {
                    value_end += 6;
                }
            }

            let limit = length.min(value_start + MAX_SECRET);
            while value_end < limit && !stops_value(bytes[value_end], header) {
                value_end += 1;
            }

            value_end
        };

        value_end = ceil_boundary(text, value_end.min(length));

        if value_end > value_start {
            out.push_str(&text[offset..value_start]);
            out.push_str(REDACTED);
            offset = value_end;
            changed = true;
        }

        i = i.max(value_end);
    }

    if !changed {
        return text.to_owned();
    }

    out.push_str(&text[offset..]);
    out
}

/// An unquoted value ends at one of these (a header's value may hold brackets).
const fn stops_value(byte: u8, header: bool) -> bool {
    match byte {
        b' ' | b'\t' | b'\r' | b'\n' | b',' | b';' | b'&' | b'"' | b'\'' => true,
        b'}' | b']' | b')' => !header,
        _ => false,
    }
}

/// Where a quoted value ends: its closing quote (a backslash escapes the next character), at most 512
/// bytes in.
fn quoted_end(bytes: &[u8], value_start: usize, quote: u8) -> usize {
    let length = bytes.len();
    let limit = value_start + MAX_SECRET;
    let mut k = value_start;

    while k < length && k < limit {
        let window_end = length.min(limit);
        let Some(found) = (k..window_end).find(|&at| bytes[at] == quote || bytes[at] == b'\\') else {
            return window_end;
        };

        k = found;
        if bytes[k] == quote {
            return k;
        }

        k += if k + 1 < length { 2 } else { 1 };
    }

    k
}

fn has_secret_hint(text: &str, extra: &SecretKeys) -> bool {
    let lower = text.to_lowercase();

    if SECRET_HINTS.iter().any(|hint| lower.contains(hint)) {
        return true;
    }

    if !extra.is_empty() {
        // Any key that normalizes to an extra name leaves that name in the text once separators are gone.
        let bare: String = lower.chars().filter(|c| !matches!(c, '-' | '_' | '.' | ' ')).collect();
        return extra.0.iter().any(|name| bare.contains(name.as_str()));
    }

    false
}

/// Credentials known by their shape, and private key blocks.
fn keys(text: &str) -> String {
    if !KEY_PREFIXES.iter().any(|hint| text.contains(hint)) && !text.contains(PEM_BEGIN) {
        return text.to_owned();
    }

    let text = pem_blocks(text);
    let bytes = text.as_bytes();
    let length = bytes.len();
    let mut out = String::new();
    let mut changed = false;
    let mut offset = 0;
    let mut i = 0;

    while i < length {
        if !is_word(bytes[i]) {
            i += 1;
            continue;
        }

        let start = i;
        while i < length && is_word(bytes[i]) {
            i += 1;
        }
        let run_end = i;

        if run_end - start < 16 || !KEY_PREFIXES.iter().any(|prefix| starts_with_at(bytes, start, prefix)) {
            continue;
        }

        // A full stop or a dash that ends a sentence is not part of the key.
        let mut end = run_end;
        while end > start && matches!(bytes[end - 1], b'.' | b'-') {
            end -= 1;
        }

        // An unsigned JWT ends in its own dot (an empty signature): give it back.
        if end < run_end
            && bytes[end] == b'.'
            && starts_with_at(bytes, start, "eyJ")
            && bytes[start..end].iter().filter(|&&b| b == b'.').count() == 1
        {
            end += 1;
        }

        if end - start <= MAX_RUN && is_known_key(&text[start..end]) {
            out.push_str(&text[offset..start]);
            out.push_str(KEY);
            offset = end;
            changed = true;
        }
    }

    if !changed {
        return text;
    }

    out.push_str(&text[offset..]);
    out
}

fn is_known_key(run: &str) -> bool {
    let length = run.len();

    if length < 16 {
        return false;
    }

    // A JWT: three base64url parts, the first two at least 10 long, the header starting eyJ ({").
    if run.starts_with("eyJ") {
        let parts: Vec<&str> = run.split('.').collect();

        return parts.len() == 3
            && parts[0].len() >= 10
            && parts[1].len() >= 10
            && is_base64url(parts[0])
            && is_base64url(parts[1])
            && (parts[2].is_empty() || is_base64url(parts[2]));
    }

    // An AWS access key id: a four-letter kind and 16 upper-case letters or digits.
    if length == 20 && AWS_PREFIXES.contains(&&run[..4]) {
        return run[4..].bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
    }

    // A Google API key: AIza and 35 more.
    if length == 39 && run.starts_with("AIza") {
        return is_base64url(&run[4..]);
    }

    for (prefix, minimum) in PREFIXED_KEYS {
        if let Some(rest) = run.strip_prefix(prefix) {
            return rest.len() >= *minimum && is_alnum(rest);
        }
    }

    if let Some(rest) = run.strip_prefix("github_pat_") {
        return rest.len() >= 40 && is_alnum(&rest.replace('_', ""));
    }

    // A Slack token: xoxb-, xoxp-, xoxa-, xoxr-, xoxs-.
    let bytes = run.as_bytes();
    if run.starts_with("xox") && b"bpars".contains(&bytes[3]) && bytes[4] == b'-' {
        return is_alnum(&run[5..].replace('-', ""));
    }

    false
}

fn is_alnum(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn is_base64url(part: &str) -> bool {
    is_alnum(&part.replace(['-', '_'], ""))
}

/// `-----BEGIN … PRIVATE KEY-----` up to its END line (or up to 16 KiB when it has none) becomes `[key]`.
fn pem_blocks(text: &str) -> String {
    if !text.contains(PEM_BEGIN) {
        return text.to_owned();
    }

    let bytes = text.as_bytes();
    let length = bytes.len();
    let mut out = String::new();
    let mut changed = false;
    let mut offset = 0;

    while let Some(begin) = find(bytes, PEM_BEGIN.as_bytes(), offset, length) {
        let after = begin + PEM_BEGIN.len();
        let header_end = find(bytes, b"-----", after, after + 80);

        let Some(header_end) = header_end.filter(|&end| bytes[begin..end].ends_with(b"PRIVATE KEY")) else {
            out.push_str(&text[offset..after]);
            offset = after;
            continue;
        };

        let window_start = header_end + 5;
        let window_end = length.min(window_start + MAX_PEM);
        let close = find(bytes, b"-----END ", window_start, window_end)
            .and_then(|end_at| find(bytes, b"-----", end_at + 9, window_end));
        let stop = ceil_boundary(text, close.map_or(window_end, |close| close + 5));

        out.push_str(&text[offset..begin]);
        out.push_str(KEY);
        offset = stop;
        changed = true;
    }

    if !changed {
        return text.to_owned();
    }

    out.push_str(&text[offset..]);
    out
}
