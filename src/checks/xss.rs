use reqwest::Client;
use tokio::time::{sleep, Duration};

use crate::finding::{Finding, Severity};
use crate::injector::{extract_forms, inject_form_fields, inject_url_params};

// Payloads: use a unique nonce so we can confirm unescaped reflection
const NONCE: &str = "wscan_xss_probe";

// Probe strings — each wraps the nonce in a way that reveals HTML/attribute context
const PROBES: &[&str] = &[
    // Basic tag injection
    &concat!("<wscan-probe>", "wscan_xss_probe", "</wscan-probe>"),
    // Attribute break-out
    &concat!("\"><wscan-probe>", "wscan_xss_probe", "</wscan-probe>"),
    // Single-quote attribute break-out
    &concat!("'><wscan-probe>", "wscan_xss_probe", "</wscan-probe>"),
    // Script tag
    &concat!("<script>/*", "wscan_xss_probe", "*/</script>"),
];

fn is_reflected_unescaped(body: &str) -> bool {
    // Check the nonce appears and is NOT HTML-encoded
    if !body.contains(NONCE) {
        return false;
    }
    // Ensure it's not just &lt;wscan-probe&gt; encoded
    !body.contains("&lt;wscan-probe&gt;") || body.contains("<wscan-probe>")
}

pub async fn check(client: &Client, urls: &[String], delay_ms: u64) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    for url in urls {
        // --- URL parameter injection ---
        for probe in PROBES {
            for (param, injected_url) in inject_url_params(url, probe) {
                if seen.contains(&injected_url) {
                    continue;
                }
                seen.insert(injected_url.clone());

                sleep(Duration::from_millis(delay_ms)).await;

                let Ok(resp) = client.get(&injected_url).send().await else { continue };
                let body = resp.text().await.unwrap_or_default();

                if is_reflected_unescaped(&body) {
                    findings.push(
                        Finding::new(
                            format!("Reflected XSS in URL parameter `{param}`"),
                            Severity::High,
                            format!(
                                "Parameter `{param}` reflects unsanitized input back in the HTML response. \
                                An attacker can inject arbitrary script payloads executed in victim browsers."
                            ),
                            url,
                            "HTML-encode all user-supplied data before reflecting it in responses. \
                            Use a Content-Security-Policy to reduce impact.",
                        )
                        .with_evidence(format!("Probe: {probe}\nURL: {injected_url}")),
                    );
                    break; // one finding per param is enough
                }
            }
        }

        // --- Form field injection ---
        let forms = extract_forms(client, url).await;
        for form in &forms {
            for probe in PROBES {
                for (field, data) in inject_form_fields(form, probe) {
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

                    if is_reflected_unescaped(&body) {
                        findings.push(
                            Finding::new(
                                format!("Reflected XSS in form field `{field}`"),
                                Severity::High,
                                format!(
                                    "Form field `{field}` (action: {}, method: {}) reflects unsanitized input \
                                    in the HTML response.",
                                    form.action, form.method
                                ),
                                url,
                                "HTML-encode all user-supplied data before reflecting it. \
                                Use framework-provided output escaping.",
                            )
                            .with_evidence(format!("Probe: {probe}\nField: {field}")),
                        );
                        break;
                    }
                }
            }
        }
    }

    findings
}
