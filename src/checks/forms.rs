use reqwest::Client;
use scraper::{Html, Selector};

use crate::finding::{Finding, Severity};

// Common CSRF token field names
const CSRF_FIELD_NAMES: &[&str] = &[
    "csrf_token",
    "csrftoken",
    "_csrf",
    "csrf",
    "_token",
    "authenticity_token",
    "csrf_middleware_token",
    "__RequestVerificationToken",
    "csrfmiddlewaretoken",
    "CSRFToken",
];

pub async fn check(client: &Client, url: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    let body = match client.get(url).send().await {
        Ok(r) => r.text().await.unwrap_or_default(),
        Err(_) => return findings,
    };

    let doc = Html::parse_document(&body);
    let form_sel = Selector::parse("form").unwrap();
    let input_sel = Selector::parse("input, meta[name]").unwrap();

    for form in doc.select(&form_sel) {
        let method = form
            .value()
            .attr("method")
            .unwrap_or("get")
            .to_uppercase();

        // CSRF only matters for state-changing methods
        if method != "POST" && method != "PUT" && method != "PATCH" && method != "DELETE" {
            continue;
        }

        let action = form.value().attr("action").unwrap_or(url);

        // Check if form has a CSRF token field
        let has_csrf = form.select(&input_sel).any(|input| {
            let name = input
                .value()
                .attr("name")
                .unwrap_or("")
                .to_lowercase();
            CSRF_FIELD_NAMES
                .iter()
                .any(|token| name.contains(&token.to_lowercase()))
        });

        if !has_csrf {
            findings.push(Finding::new(
                "Possible missing CSRF token on form",
                Severity::Medium,
                format!(
                    "A {} form with action `{}` has no detectable CSRF token field. \
                    If this endpoint changes state, it may be vulnerable to cross-site request forgery.",
                    method, action
                ),
                url,
                "Add a CSRF token to all state-changing forms. Use framework-provided CSRF protection.",
            ));
        }
    }

    findings
}
