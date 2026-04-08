use reqwest::Client;
use tokio::time::{sleep, Duration};

use crate::finding::{Finding, Severity};
use crate::injector::{extract_forms, inject_form_fields, inject_url_params};

const PAYLOADS: &[&str] = &[
    "'",
    "''",
    "\"",
    "' OR '1'='1",
    "' OR 1=1--",
    "\" OR \"1\"=\"1",
    "'; --",
    "1 AND 1=2",
    "1' AND '1'='2",
];

struct DbErrorPattern {
    db: &'static str,
    pattern: &'static str,
    severity: crate::finding::Severity,
}

const DB_ERRORS: &[DbErrorPattern] = &[
    DbErrorPattern { db: "MySQL",      pattern: "you have an error in your sql syntax",              severity: Severity::Critical },
    DbErrorPattern { db: "MySQL",      pattern: "warning: mysql_",                                   severity: Severity::Critical },
    DbErrorPattern { db: "MySQL",      pattern: "supplied argument is not a valid mysql",             severity: Severity::Critical },
    DbErrorPattern { db: "PostgreSQL", pattern: "error: syntax error at or near",                    severity: Severity::Critical },
    DbErrorPattern { db: "PostgreSQL", pattern: "unterminated quoted string at or near",             severity: Severity::Critical },
    DbErrorPattern { db: "PostgreSQL", pattern: "pg_query():",                                       severity: Severity::Critical },
    DbErrorPattern { db: "MSSQL",      pattern: "unclosed quotation mark after the character string", severity: Severity::Critical },
    DbErrorPattern { db: "MSSQL",      pattern: "incorrect syntax near",                             severity: Severity::High    },
    DbErrorPattern { db: "Oracle",     pattern: "ora-01756",                                         severity: Severity::Critical },
    DbErrorPattern { db: "Oracle",     pattern: "quoted string not properly terminated",             severity: Severity::Critical },
    DbErrorPattern { db: "SQLite",     pattern: "sqlite3::exception",                                severity: Severity::Critical },
    DbErrorPattern { db: "SQLite",     pattern: "sqlite_error",                                      severity: Severity::Critical },
    DbErrorPattern { db: "SQLite",     pattern: "unrecognized token",                                severity: Severity::High    },
    DbErrorPattern { db: "Generic",    pattern: "sql syntax",                                        severity: Severity::High    },
    DbErrorPattern { db: "Generic",    pattern: "mysql_fetch_array()",                               severity: Severity::High    },
    DbErrorPattern { db: "Generic",    pattern: "invalid query",                                     severity: Severity::Medium  },
];

fn detect_error(body: &str) -> Option<(&'static str, &'static Severity)> {
    let lower = body.to_lowercase();
    for pattern in DB_ERRORS {
        if lower.contains(pattern.pattern) {
            return Some((pattern.db, &pattern.severity));
        }
    }
    None
}

pub async fn check(client: &Client, urls: &[String], delay_ms: u64) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    for url in urls {
        // --- URL parameter injection ---
        for payload in PAYLOADS {
            for (param, injected_url) in inject_url_params(url, payload) {
                if seen.contains(&injected_url) {
                    continue;
                }
                seen.insert(injected_url.clone());

                sleep(Duration::from_millis(delay_ms)).await;

                let Ok(resp) = client.get(&injected_url).send().await else { continue };
                let body = resp.text().await.unwrap_or_default();

                if let Some((db, severity)) = detect_error(&body) {
                    findings.push(
                        Finding::new(
                            format!("SQL Injection in URL parameter `{param}` ({db})"),
                            severity.clone(),
                            format!(
                                "Parameter `{param}` triggers a {db} database error when injected with SQL metacharacters. \
                                This strongly indicates a SQL injection vulnerability."
                            ),
                            url,
                            "Use parameterized queries / prepared statements. Never interpolate user input into SQL strings.",
                        )
                        .with_evidence(format!("Payload: {payload}\nURL: {injected_url}")),
                    );
                    break; // one finding per param
                }
            }
        }

        // --- Form field injection ---
        let forms = extract_forms(client, url).await;
        for form in &forms {
            for payload in PAYLOADS {
                for (field, data) in inject_form_fields(form, payload) {
                    sleep(Duration::from_millis(delay_ms)).await;

                    let body = if form.method == "POST" {
                        match client.post(&form.action).form(&data).send().await {
                            Ok(r) => r.text().await.unwrap_or_default(),
                            Err(_) => continue,
                        }
                    } else {
                        match client.get(&form.action).query(&data).send().await {
                            Ok(r) => r.text().await.unwrap_or_default(),
                            Err(_) => continue,
                        }
                    };

                    if let Some((db, severity)) = detect_error(&body) {
                        findings.push(
                            Finding::new(
                                format!("SQL Injection in form field `{field}` ({db})"),
                                severity.clone(),
                                format!(
                                    "Form field `{field}` (action: {}, method: {}) triggers a {db} \
                                    database error on SQL metacharacter injection.",
                                    form.action, form.method
                                ),
                                url,
                                "Use parameterized queries / prepared statements.",
                            )
                            .with_evidence(format!("Payload: {payload}\nField: {field}")),
                        );
                        break;
                    }
                }
            }
        }
    }

    findings
}
