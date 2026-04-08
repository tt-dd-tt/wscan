use reqwest::Client;

use crate::finding::{Finding, Severity};

struct HeaderCheck {
    name: &'static str,
    severity: Severity,
    description: &'static str,
    remediation: &'static str,
}

const REQUIRED_HEADERS: &[HeaderCheck] = &[
    HeaderCheck {
        name: "Content-Security-Policy",
        severity: Severity::High,
        description: "Missing Content-Security-Policy header. Allows XSS and data injection attacks.",
        remediation: "Add a strict CSP header, e.g. `Content-Security-Policy: default-src 'self'`",
    },
    HeaderCheck {
        name: "Strict-Transport-Security",
        severity: Severity::High,
        description: "Missing HSTS header. Browser may allow HTTP downgrade attacks.",
        remediation: "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`",
    },
    HeaderCheck {
        name: "X-Frame-Options",
        severity: Severity::Medium,
        description: "Missing X-Frame-Options header. Site may be embeddable in iframes (clickjacking).",
        remediation: "Add `X-Frame-Options: DENY` or use CSP `frame-ancestors 'none'`",
    },
    HeaderCheck {
        name: "X-Content-Type-Options",
        severity: Severity::Medium,
        description: "Missing X-Content-Type-Options header. Browser may MIME-sniff responses.",
        remediation: "Add `X-Content-Type-Options: nosniff`",
    },
    HeaderCheck {
        name: "Referrer-Policy",
        severity: Severity::Low,
        description: "Missing Referrer-Policy header. Full URL may leak in Referer header to third parties.",
        remediation: "Add `Referrer-Policy: strict-origin-when-cross-origin`",
    },
    HeaderCheck {
        name: "Permissions-Policy",
        severity: Severity::Low,
        description: "Missing Permissions-Policy header. Browser features (camera, mic, geolocation) are unrestricted.",
        remediation: "Add `Permissions-Policy: geolocation=(), camera=(), microphone=()`",
    },
];

struct BadHeaderCheck {
    name: &'static str,
    severity: Severity,
    description: &'static str,
    remediation: &'static str,
}

const BAD_HEADERS: &[BadHeaderCheck] = &[
    BadHeaderCheck {
        name: "X-Powered-By",
        severity: Severity::Info,
        description: "X-Powered-By header reveals server technology (fingerprinting aid).",
        remediation: "Remove the X-Powered-By header from server config.",
    },
    BadHeaderCheck {
        name: "Server",
        severity: Severity::Info,
        description: "Server header reveals web server software and version.",
        remediation: "Configure your server to suppress or obscure the Server header.",
    },
];

pub async fn check(client: &Client, url: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(_) => return findings,
    };

    let headers = resp.headers().clone();

    for check in REQUIRED_HEADERS {
        if !headers.contains_key(check.name) {
            findings.push(Finding::new(
                format!("Missing security header: {}", check.name),
                check.severity.clone(),
                check.description,
                url,
                check.remediation,
            ));
        }
    }

    for check in BAD_HEADERS {
        if let Some(value) = headers.get(check.name) {
            findings.push(
                Finding::new(
                    format!("Information disclosure via {} header", check.name),
                    check.severity.clone(),
                    check.description,
                    url,
                    check.remediation,
                )
                .with_evidence(format!(
                    "{}: {}",
                    check.name,
                    value.to_str().unwrap_or("<non-utf8>")
                )),
            );
        }
    }

    findings
}
