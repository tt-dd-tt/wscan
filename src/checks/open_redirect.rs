use reqwest::Client;
use tokio::time::{sleep, Duration};
use url::Url;

use crate::finding::{Finding, Severity};

// Param names commonly used for redirects
const REDIRECT_PARAMS: &[&str] = &[
    "redirect",
    "redirect_url",
    "redirect_uri",
    "url",
    "next",
    "return",
    "return_url",
    "returnUrl",
    "goto",
    "destination",
    "redir",
    "continue",
    "target",
    "link",
    "location",
    "forward",
    "to",
    "ref",
];

// Deliberately unresolvable test domain — we just check if the scanner
// gets redirected to a *different host*, not whether this domain loads.
const REDIRECT_PAYLOAD: &str = "https://open-redirect.wscan-test.invalid/path";

pub async fn check(client: &Client, urls: &[String], delay_ms: u64) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();

    for url in urls {
        let Ok(base) = Url::parse(url) else { continue };

        let params: Vec<String> = base
            .query_pairs()
            .map(|(k, _)| k.into_owned())
            .collect();

        // Only probe params whose names match redirect heuristics
        let redirect_params: Vec<String> = params
            .into_iter()
            .filter(|p| {
                let lower = p.to_lowercase();
                REDIRECT_PARAMS.iter().any(|r| lower.contains(r))
            })
            .collect();

        for param in redirect_params {
            // Build URL with this param set to our payload
            let mut probed = base.clone();
            probed.set_query(None);
            {
                let mut q = probed.query_pairs_mut();
                for (k, v) in base.query_pairs() {
                    if k == param.as_str() {
                        q.append_pair(&k, REDIRECT_PAYLOAD);
                    } else {
                        q.append_pair(&k, &v);
                    }
                }
            }
            let probed_url = probed.to_string();

            sleep(Duration::from_millis(delay_ms)).await;

            // Use a client that follows redirects, capture final URL
            let Ok(resp) = client.get(&probed_url).send().await else { continue };

            let final_url = resp.url().to_string();
            let final_host = Url::parse(&final_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string));
            let target_host = base.host_str().map(str::to_string);

            if final_host.is_some() && final_host != target_host {
                findings.push(
                    Finding::new(
                        format!("Open Redirect via parameter `{param}`"),
                        Severity::Medium,
                        format!(
                            "Parameter `{param}` causes the server to redirect to an arbitrary external host. \
                            Attackers can craft phishing links that appear to come from your domain."
                        ),
                        url,
                        "Validate redirect targets against an allowlist of trusted URLs. \
                        Reject or sanitize any `Location` header that points off-domain.",
                    )
                    .with_evidence(format!(
                        "Injected: {REDIRECT_PAYLOAD}\nFinal URL: {final_url}"
                    )),
                );
            }
        }
    }

    findings
}
