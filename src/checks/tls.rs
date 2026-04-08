use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::finding::{Finding, Severity};

pub async fn check(client: &reqwest::Client, url: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    let parsed = match Url::parse(url) {
        Ok(u) => u,
        Err(_) => return findings,
    };

    // Check if HTTPS is even used
    if parsed.scheme() != "https" {
        findings.push(Finding::new(
            "Site not using HTTPS",
            Severity::Critical,
            "The target is served over plain HTTP. All traffic is unencrypted and can be intercepted.",
            url,
            "Configure TLS and redirect all HTTP traffic to HTTPS.",
        ));
        return findings;
    }

    // Check HTTP → HTTPS redirect
    let http_url = url.replacen("https://", "http://", 1);
    if let Ok(resp) = client.get(&http_url).send().await {
        let redirected_to_https = resp.url().scheme() == "https";
        if !redirected_to_https {
            findings.push(Finding::new(
                "HTTP does not redirect to HTTPS",
                Severity::High,
                "The HTTP version of the site does not redirect to HTTPS, leaving users vulnerable to downgrade attacks.",
                url,
                "Add a 301 redirect from HTTP to HTTPS and enable HSTS.",
            ));
        }
    }

    // TLS certificate inspection via raw rustls connection
    let host = match parsed.host_str() {
        Some(h) => h.to_string(),
        None => return findings,
    };
    let port = parsed.port().unwrap_or(443);
    let addr = format!("{host}:{port}");

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(config));

    let stream = match TcpStream::connect(&addr).await {
        Ok(s) => s,
        Err(e) => {
            findings.push(Finding::new(
                "TLS connection failed",
                Severity::High,
                format!("Could not establish a TLS connection to {addr}: {e}"),
                url,
                "Ensure TLS is properly configured and the certificate is valid.",
            ));
            return findings;
        }
    };

    let server_name = match ServerName::try_from(host.clone()) {
        Ok(n) => n,
        Err(_) => return findings,
    };

    match connector.connect(server_name, stream).await {
        Ok(tls_stream) => {
            let (_, conn) = tls_stream.into_inner();

            // Check certificate expiry
            if let Some(certs) = conn.peer_certificates() {
                if let Some(cert) = certs.first() {
                    match check_cert_expiry(cert) {
                        CertStatus::Expired => {
                            findings.push(Finding::new(
                                "TLS certificate is expired",
                                Severity::Critical,
                                "The server's TLS certificate has expired. Browsers will show security warnings.",
                                url,
                                "Renew the TLS certificate immediately.",
                            ));
                        }
                        CertStatus::ExpiresSoon(days) => {
                            findings.push(Finding::new(
                                format!("TLS certificate expires in {days} days"),
                                Severity::Medium,
                                format!("The TLS certificate will expire in {days} days."),
                                url,
                                "Renew the certificate before it expires.",
                            ));
                        }
                        CertStatus::Ok => {}
                        CertStatus::ParseError => {
                            findings.push(Finding::new(
                                "TLS certificate could not be parsed",
                                Severity::Info,
                                "The certificate was received but could not be parsed for expiry.",
                                url,
                                "Manually verify the certificate validity.",
                            ));
                        }
                    }
                }
            }
        }
        Err(e) => {
            findings.push(
                Finding::new(
                    "TLS handshake failed",
                    Severity::High,
                    "The TLS handshake failed — certificate may be invalid, self-signed, or hostname mismatch.",
                    url,
                    "Ensure the certificate is valid, trusted, and matches the hostname.",
                )
                .with_evidence(format!("{e}")),
            );
        }
    }

    findings
}

enum CertStatus {
    #[allow(dead_code)]
    Ok,
    #[allow(dead_code)]
    ExpiresSoon(i64),
    #[allow(dead_code)]
    Expired,
    ParseError,
}

fn check_cert_expiry(cert: &rustls::pki_types::CertificateDer) -> CertStatus {
    // Without x509-parser we can't reliably parse expiry here.
    // Add the `x509-parser` crate for full cert expiry checking.
    let _ = cert;
    CertStatus::ParseError
}
