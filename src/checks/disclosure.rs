use reqwest::{Client, StatusCode};
use url::Url;

use crate::finding::{Finding, Severity};

struct SensitivePath {
    path: &'static str,
    severity: Severity,
    description: &'static str,
}

const SENSITIVE_PATHS: &[SensitivePath] = &[
    SensitivePath { path: "/.env", severity: Severity::Critical, description: "Exposed .env file may contain secrets, API keys, and database credentials." },
    SensitivePath { path: "/.env.local", severity: Severity::Critical, description: "Exposed .env.local file may contain local environment secrets." },
    SensitivePath { path: "/.env.production", severity: Severity::Critical, description: "Exposed .env.production file may contain production credentials." },
    SensitivePath { path: "/.git/config", severity: Severity::High, description: "Exposed .git/config leaks repository info and may enable source code dumping." },
    SensitivePath { path: "/.git/HEAD", severity: Severity::High, description: "Exposed .git directory — git history and source may be downloadable." },
    SensitivePath { path: "/wp-config.php", severity: Severity::Critical, description: "Exposed wp-config.php contains WordPress database credentials." },
    SensitivePath { path: "/config.php", severity: Severity::High, description: "Exposed config.php may contain application credentials." },
    SensitivePath { path: "/database.yml", severity: Severity::High, description: "Exposed database.yml (Rails) may contain database credentials." },
    SensitivePath { path: "/config/database.yml", severity: Severity::High, description: "Exposed Rails database config with credentials." },
    SensitivePath { path: "/phpinfo.php", severity: Severity::Medium, description: "phpinfo() page exposes PHP configuration, environment variables, and server details." },
    SensitivePath { path: "/server-status", severity: Severity::Medium, description: "Apache mod_status exposes live request data and server internals." },
    SensitivePath { path: "/server-info", severity: Severity::Medium, description: "Apache mod_info exposes server configuration details." },
    SensitivePath { path: "/.DS_Store", severity: Severity::Low, description: "Exposed .DS_Store (macOS) leaks directory structure." },
    SensitivePath { path: "/backup.zip", severity: Severity::High, description: "Exposed backup archive may contain full application source." },
    SensitivePath { path: "/backup.tar.gz", severity: Severity::High, description: "Exposed backup archive may contain full application source." },
    SensitivePath { path: "/dump.sql", severity: Severity::Critical, description: "Exposed SQL dump may contain full database contents." },
    SensitivePath { path: "/api/swagger.json", severity: Severity::Info, description: "Swagger/OpenAPI spec exposed — reveals all API endpoints and parameters." },
    SensitivePath { path: "/swagger.json", severity: Severity::Info, description: "Swagger/OpenAPI spec exposed." },
    SensitivePath { path: "/api/docs", severity: Severity::Info, description: "API documentation exposed publicly." },
    SensitivePath { path: "/.htpasswd", severity: Severity::Critical, description: "Exposed .htpasswd contains hashed credentials." },
    SensitivePath { path: "/.htaccess", severity: Severity::Medium, description: "Exposed .htaccess reveals server configuration rules." },
    SensitivePath { path: "/crossdomain.xml", severity: Severity::Low, description: "crossdomain.xml policy may allow unintended cross-domain access." },
    SensitivePath { path: "/clientaccesspolicy.xml", severity: Severity::Low, description: "Silverlight access policy may allow unintended cross-domain access." },
];

pub async fn check(client: &Client, base_url: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    let base = match Url::parse(base_url) {
        Ok(u) => u,
        Err(_) => return findings,
    };

    let tasks: Vec<_> = SENSITIVE_PATHS
        .iter()
        .map(|sp| {
            let url = base.join(sp.path).ok().map(|u| u.to_string());
            (sp, url)
        })
        .collect();

    for (sp, url) in tasks {
        let Some(url) = url else { continue };

        let resp = match client.get(&url).send().await {
            Ok(r) => r,
            Err(_) => continue,
        };

        if resp.status() == StatusCode::OK {
            // Avoid false positives: check body is non-trivial and not a 200-wrapped 404
            let body = resp.text().await.unwrap_or_default();
            if body.len() < 10 {
                continue;
            }
            // Common soft-404 signals
            if body.to_lowercase().contains("page not found")
                || body.to_lowercase().contains("404")
                    && body.len() < 500
            {
                continue;
            }

            findings.push(
                Finding::new(
                    format!("Sensitive file exposed: {}", sp.path),
                    sp.severity.clone(),
                    sp.description,
                    &url,
                    "Remove or restrict access to this file via server configuration.",
                )
                .with_evidence(format!("HTTP 200 OK — {} bytes returned", body.len())),
            );
        }
    }

    findings
}
