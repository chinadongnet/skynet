//! 明文记录落盘前的脱敏。
//!
//! 只处理头：凭据几乎总是放在这几个头里，而且头的结构是确定的。正文不做脱敏
//! （登录表单里的密码之类仍然会被原样保存），这一点在界面和文档里有说明。

/// 被脱敏的值替换成这个占位。
pub const REDACTED: &str = "[已脱敏]";

/// 值会被整体替换的头（小写）。
const SENSITIVE: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-amz-security-token",
    "x-csrf-token",
    "x-xsrf-token",
];

/// 把敏感头的值替换掉。`Authorization` 这类头保留认证方案（`Bearer`、`Basic`），
/// 方便分析时知道用的是哪种认证；`Set-Cookie` 保留 cookie 名和属性，只去掉值。
pub fn redact_headers(headers: &mut [(String, String)]) {
    for (name, value) in headers.iter_mut() {
        let lower = name.to_ascii_lowercase();
        if !SENSITIVE.contains(&lower.as_str()) {
            continue;
        }
        *value = match lower.as_str() {
            "authorization" | "proxy-authorization" => redact_credentials(value),
            "cookie" => redact_cookie(value),
            "set-cookie" => redact_set_cookie(value),
            _ => REDACTED.to_owned(),
        };
    }
}

fn redact_credentials(value: &str) -> String {
    match value.trim().split_once(' ') {
        Some((scheme, _)) if !scheme.is_empty() => format!("{scheme} {REDACTED}"),
        _ => REDACTED.to_owned(),
    }
}

/// `a=1; b=2` → `a=[已脱敏]; b=[已脱敏]`
fn redact_cookie(value: &str) -> String {
    value
        .split(';')
        .map(|pair| match pair.trim().split_once('=') {
            Some((name, _)) => format!("{name}={REDACTED}"),
            None => REDACTED.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// `sid=abc; Path=/; HttpOnly` → `sid=[已脱敏]; Path=/; HttpOnly`
fn redact_set_cookie(value: &str) -> String {
    let mut parts = value.split(';');
    let first = match parts.next().unwrap_or("").trim().split_once('=') {
        Some((name, _)) => format!("{name}={REDACTED}"),
        None => REDACTED.to_owned(),
    };
    std::iter::once(first)
        .chain(parts.map(|attribute| attribute.trim().to_owned()))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(name: &str, value: &str) -> String {
        let mut headers = vec![(name.to_owned(), value.to_owned())];
        redact_headers(&mut headers);
        headers.remove(0).1
    }

    #[test]
    fn credentials_keep_only_the_scheme() {
        assert_eq!(run("Authorization", "Bearer abc.def.ghi"), "Bearer [已脱敏]");
        assert_eq!(run("AUTHORIZATION", "Basic dXNlcjpwYXNz"), "Basic [已脱敏]");
        assert_eq!(run("Proxy-Authorization", "token"), "[已脱敏]");
    }

    #[test]
    fn cookies_keep_names_only() {
        assert_eq!(
            run("Cookie", "sid=abc123; theme=dark"),
            "sid=[已脱敏]; theme=[已脱敏]"
        );
        assert_eq!(
            run("Set-Cookie", "sid=abc123; Path=/; HttpOnly; Max-Age=3600"),
            "sid=[已脱敏]; Path=/; HttpOnly; Max-Age=3600"
        );
    }

    #[test]
    fn other_sensitive_headers_are_fully_replaced() {
        assert_eq!(run("X-Api-Key", "k-123"), "[已脱敏]");
        assert_eq!(run("x-csrf-token", "t"), "[已脱敏]");
    }

    #[test]
    fn ordinary_headers_are_untouched() {
        assert_eq!(run("Content-Type", "application/json"), "application/json");
        assert_eq!(run("User-Agent", "curl/8.0"), "curl/8.0");
        // 名字里包含敏感词但不是敏感头。
        assert_eq!(run("X-Cookie-Policy", "strict"), "strict");
    }

    #[test]
    fn secrets_do_not_survive_anywhere_in_the_output() {
        let mut headers = vec![
            ("Authorization".to_owned(), "Bearer SECRET1".to_owned()),
            ("Cookie".to_owned(), "a=SECRET2; b=SECRET3".to_owned()),
            ("Set-Cookie".to_owned(), "c=SECRET4; Secure".to_owned()),
            ("X-Auth-Token".to_owned(), "SECRET5".to_owned()),
        ];
        redact_headers(&mut headers);
        let joined = format!("{headers:?}");
        assert!(!joined.contains("SECRET"), "{joined}");
    }
}
