//! Strict parser for the customer-hosted operator session cookie.
//!
//! The HTTP host must issue this cookie only over HTTPS with
//! `Secure; HttpOnly; SameSite=Strict; Path=/` and no `Domain` attribute
//! (the `__Host-` prefix requirements). This module only extracts a token;
//! it does not authenticate it, create a session, or set response cookies.

pub const OPERATOR_SESSION_COOKIE_NAME: &str = "__Host-ujani_operator_session";
pub const MAX_COOKIE_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_OPERATOR_SESSION_TOKEN_BYTES: usize = 2 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorSessionCookieError {
    Missing,
    Duplicate,
    Malformed,
}

/// Extract exactly one syntactically valid UJANI operator session token from
/// one or more HTTP Cookie header values.
///
/// Both supported policy token shapes are accepted:
/// - `hex_payload.hex_hmac` (the single-key session authenticator);
/// - `key_id.hex_payload.hex_hmac` (the provider-backed key-ring verifier).
///
/// Signature verification, expiry, revocation and tenant/role authorization
/// remain the responsibility of the operator session verifier. The caller
/// must reject this error without attempting a fallback to query parameters,
/// local storage, another cookie name or a caller-supplied tenant.
pub fn extract_operator_session_cookie<'a>(
    cookie_headers: &'a [&'a str],
) -> Result<&'a str, OperatorSessionCookieError> {
    let mut total_header_bytes = 0usize;
    let mut found: Option<&'a str> = None;

    for header in cookie_headers {
        total_header_bytes = total_header_bytes
            .checked_add(header.len())
            .ok_or(OperatorSessionCookieError::Malformed)?;
        if total_header_bytes > MAX_COOKIE_HEADER_BYTES
            || !header.is_ascii()
            || header
                .bytes()
                .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
        {
            return Err(OperatorSessionCookieError::Malformed);
        }

        for raw_pair in header.split(';') {
            let pair = raw_pair.trim_matches(|character| character == ' ' || character == '\t');
            if pair.is_empty() {
                continue;
            }
            let Some((raw_name, raw_value)) = pair.split_once('=') else {
                continue;
            };
            let name = raw_name.trim_matches(|character| character == ' ' || character == '\t');
            if name != OPERATOR_SESSION_COOKIE_NAME {
                continue;
            }

            if found.is_some() {
                return Err(OperatorSessionCookieError::Duplicate);
            }

            let value = raw_value.trim_matches(|character| character == ' ' || character == '\t');
            if !valid_session_token_shape(value) {
                return Err(OperatorSessionCookieError::Malformed);
            }
            found = Some(value);
        }
    }

    found.ok_or(OperatorSessionCookieError::Missing)
}

fn valid_session_token_shape(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_OPERATOR_SESSION_TOKEN_BYTES || !value.is_ascii() {
        return false;
    }

    let parts: Vec<&str> = value.split('.').collect();
    match parts.as_slice() {
        [payload, signature] => valid_hex_segment(payload) && valid_signature_segment(signature),
        [key_id, payload, signature] => {
            valid_key_id(key_id) && valid_hex_segment(payload) && valid_signature_segment(signature)
        }
        _ => false,
    }
}

fn valid_hex_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len().is_multiple_of(2)
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_signature_segment(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_key_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signature() -> String {
        "ab".repeat(32)
    }

    #[test]
    fn extracts_legacy_and_provider_backed_token_shapes() {
        let legacy = format!("01020304.{}", signature());
        let headers = [format!(
            "theme=dark; {OPERATOR_SESSION_COOKIE_NAME}={legacy}"
        )];
        assert_eq!(
            extract_operator_session_cookie(&[headers[0].as_str()]),
            Ok(legacy.as_str())
        );

        let provider = format!("customer-key-01.01020304.{}", signature());
        let headers = [format!("{OPERATOR_SESSION_COOKIE_NAME}={provider}")];
        assert_eq!(
            extract_operator_session_cookie(&[headers[0].as_str()]),
            Ok(provider.as_str())
        );
    }

    #[test]
    fn accepts_cookie_split_across_multiple_header_values() {
        let token = format!("01020304.{}", signature());
        let first = "theme=dark";
        let second = format!("{OPERATOR_SESSION_COOKIE_NAME}={token}");
        assert_eq!(
            extract_operator_session_cookie(&[first, second.as_str()]),
            Ok(token.as_str())
        );
    }

    #[test]
    fn missing_and_duplicate_session_cookies_are_distinct_failures() {
        assert_eq!(
            extract_operator_session_cookie(&["theme=dark; locale=en"]),
            Err(OperatorSessionCookieError::Missing)
        );
        let token = format!("01020304.{}", signature());
        let duplicate = format!(
            "{OPERATOR_SESSION_COOKIE_NAME}={token}; {OPERATOR_SESSION_COOKIE_NAME}={token}"
        );
        assert_eq!(
            extract_operator_session_cookie(&[duplicate.as_str()]),
            Err(OperatorSessionCookieError::Duplicate)
        );
        assert_eq!(
            extract_operator_session_cookie(&[
                format!("{OPERATOR_SESSION_COOKIE_NAME}={token}").as_str(),
                format!("{OPERATOR_SESSION_COOKIE_NAME}={token}").as_str(),
            ]),
            Err(OperatorSessionCookieError::Duplicate)
        );
    }

    #[test]
    fn rejects_malformed_tokens_without_accepting_url_or_bearer_fallbacks() {
        let invalid = [
            "",
            "01020304",
            "01020304.zz",
            "0102030g.abababababababababababababababababababababababababababababababab",
            "01020304.ababababababababababababababababababababababababababababababab",
            "key.with.dot.01020304.abababababababababababababababababababababababababababababababab",
            "key-01.01020304.abababababababababababababababababababababababababababababababab%2F",
            "Bearer 01020304.abababababababababababababababababababababababababababababababab",
        ];
        for value in invalid {
            let header = format!("{OPERATOR_SESSION_COOKIE_NAME}={value}");
            assert_eq!(
                extract_operator_session_cookie(&[header.as_str()]),
                Err(OperatorSessionCookieError::Malformed),
                "must reject malformed cookie token: {value:?}"
            );
        }
    }

    #[test]
    fn rejects_oversized_or_control_character_cookie_headers() {
        let oversized = "a".repeat(MAX_COOKIE_HEADER_BYTES + 1);
        assert_eq!(
            extract_operator_session_cookie(&[oversized.as_str()]),
            Err(OperatorSessionCookieError::Malformed)
        );
        assert_eq!(
            extract_operator_session_cookie(&["theme=dark\r\nX-Injected: yes"]),
            Err(OperatorSessionCookieError::Malformed)
        );
        let huge_token = "a".repeat(MAX_OPERATOR_SESSION_TOKEN_BYTES + 1);
        let header = format!("{OPERATOR_SESSION_COOKIE_NAME}={huge_token}");
        assert_eq!(
            extract_operator_session_cookie(&[header.as_str()]),
            Err(OperatorSessionCookieError::Malformed)
        );
    }

    #[test]
    fn session_cookie_name_is_case_sensitive_and_aliases_are_not_accepted() {
        let token = format!("01020304.{}", signature());
        let wrong_case = format!("__host-ujani_operator_session={token}");
        assert_eq!(
            extract_operator_session_cookie(&[wrong_case.as_str()]),
            Err(OperatorSessionCookieError::Missing)
        );
    }

    #[test]
    fn unrelated_cookies_do_not_change_the_session_cookie_value() {
        let token = format!("01020304.{}", signature());
        let header = format!(
            "theme=dark; other=untrusted; {OPERATOR_SESSION_COOKIE_NAME}={token}; locale=en"
        );
        assert_eq!(
            extract_operator_session_cookie(&[header.as_str()]),
            Ok(token.as_str())
        );
    }
}
