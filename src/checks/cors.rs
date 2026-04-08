use reqwest::Client;

use crate::finding::{Finding, Severity};

pub async fn check(client: &Client, url: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    // Send a request with a suspicious Origin to probe CORS policy
    let probe_origin = "https://evil.attacker.com";

    let resp = match client
        .get(url)
        .header("Origin", probe_origin)
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => return findings,
    };

    let headers = resp.headers();

    if let Some(acao) = headers.get("Access-Control-Allow-Origin") {
        let val = acao.to_str().unwrap_or("");

        if val == "*" {
            findings.push(
                Finding::new(
                    "CORS: Wildcard Access-Control-Allow-Origin",
                    Severity::Medium,
                    "The server returns `Access-Control-Allow-Origin: *`, allowing any origin to read responses. \
                    This is a problem if the endpoint returns sensitive data.",
                    url,
                    "Restrict ACAO to specific trusted origins. Never use `*` on authenticated endpoints.",
                )
                .with_evidence(format!("Access-Control-Allow-Origin: {val}")),
            );
        } else if val == probe_origin {
            // Server reflects arbitrary Origin — check if credentials are also allowed
            let credentials_allowed = headers
                .get("Access-Control-Allow-Credentials")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);

            if credentials_allowed {
                findings.push(
                    Finding::new(
                        "CORS: Arbitrary origin reflected with credentials allowed",
                        Severity::High,
                        "The server reflects any Origin header and sets Access-Control-Allow-Credentials: true. \
                        This allows cross-origin requests with cookies/auth headers from any site.",
                        url,
                        "Validate Origin against a strict allowlist. Never reflect arbitrary Origins when credentials are enabled.",
                    )
                    .with_evidence(format!(
                        "Access-Control-Allow-Origin: {val}\nAccess-Control-Allow-Credentials: true"
                    )),
                );
            } else {
                findings.push(
                    Finding::new(
                        "CORS: Arbitrary origin reflected",
                        Severity::Medium,
                        "The server reflects any Origin header in Access-Control-Allow-Origin.",
                        url,
                        "Validate Origin against a strict allowlist rather than reflecting it.",
                    )
                    .with_evidence(format!("Access-Control-Allow-Origin: {val}")),
                );
            }
        }
    }

    findings
}
