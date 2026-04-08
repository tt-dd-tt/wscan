mod checks;
mod crawler;
mod finding;
mod injector;
mod report;

use std::io::{self, Write};
use std::time::Instant;

use clap::Parser;
use colored::Colorize;
use reqwest::Client;
use url::Url;

use crawler::Crawler;
use report::Report;

#[derive(Parser, Debug)]
#[command(
    name = "wscan",
    about = "Passive web vulnerability scanner — authorized testing only",
    version
)]
struct Args {
    /// Target URL (e.g. https://example.com)
    target: String,

    /// Crawl depth (default: 2)
    #[arg(short, long, default_value_t = 2)]
    depth: usize,

    /// Output results as JSON to a file
    #[arg(short, long)]
    output: Option<String>,

    /// Enable active injection probes: XSS, SQLi, open redirect (Phase 2)
    #[arg(long)]
    active: bool,

    /// Delay between requests in milliseconds — active scan only (default: 100)
    #[arg(long, default_value_t = 100)]
    delay: u64,

    /// Skip the authorization prompt (only use if you own the target)
    #[arg(long)]
    no_prompt: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    println!();
    println!("{}", "╔══════════════════════════════════════════════════╗".yellow());
    println!("{}", "║        WEB VULNERABILITY SCANNER (wscan)         ║".yellow().bold());
    println!("{}", "╚══════════════════════════════════════════════════╝".yellow());
    println!();

    if !args.no_prompt {
        println!("{}", "⚠  AUTHORIZATION REQUIRED".red().bold());
        println!("   Only scan systems you own or have explicit written permission to test.");
        println!("   Unauthorized scanning may be illegal under the CFAA and similar laws.");
        println!();
        print!("   I confirm I have authorization to scan {} [y/N]: ", args.target.cyan());
        io::stdout().flush().unwrap();

        let mut input = String::new();
        io::stdin().read_line(&mut input).unwrap();
        if !input.trim().eq_ignore_ascii_case("y") {
            println!("{}", "Scan aborted.".red());
            std::process::exit(1);
        }
        println!();
    }

    // Validate URL
    let base_url = match Url::parse(&args.target) {
        Ok(u) if u.scheme() == "http" || u.scheme() == "https" => u,
        _ => {
            eprintln!("{} Invalid URL: {}", "ERROR:".red().bold(), args.target);
            std::process::exit(1);
        }
    };

    let client = Client::builder()
        .user_agent("wscan/0.1 (security scanner — authorized testing)")
        .danger_accept_invalid_certs(false)
        .redirect(reqwest::redirect::Policy::limited(10))
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .expect("Failed to build HTTP client");

    println!("  {} {}", "Target:".dimmed(), base_url.as_str().cyan());
    println!("  {} {}", "Depth:".dimmed(), args.depth);
    println!(
        "  {} {}",
        "Mode:".dimmed(),
        if args.active { "passive + active".yellow() } else { "passive only".dimmed() }
    );
    println!();

    let start = Instant::now();

    // Phase 1: Crawl
    println!("{}", "[ 1/5 ] Crawling site...".bright_white());
    let crawler = Crawler::new(client.clone(), base_url.clone(), args.depth);
    let urls = crawler.crawl().await;
    println!("        Found {} URL(s)", urls.len());

    let mut all_findings = Vec::new();

    // Phase 2: TLS check (once, on base URL)
    println!("{}", "[ 2/5 ] Checking TLS/HTTPS...".bright_white());
    let tls_findings = checks::tls::check(&client, base_url.as_str()).await;
    println!("        {} finding(s)", tls_findings.len());
    all_findings.extend(tls_findings);

    // Phase 3: Security headers (base URL)
    println!("{}", "[ 3/5 ] Checking security headers...".bright_white());
    let header_findings = checks::headers::check(&client, base_url.as_str()).await;
    println!("        {} finding(s)", header_findings.len());
    all_findings.extend(header_findings);

    // Phase 4: CORS (base URL)
    println!("{}", "[ 4/5 ] Checking CORS policy...".bright_white());
    let cors_findings = checks::cors::check(&client, base_url.as_str()).await;
    println!("        {} finding(s)", cors_findings.len());
    all_findings.extend(cors_findings);

    // Phase 5: Sensitive file disclosure + CSRF forms (all crawled URLs)
    println!("{}", "[ 5/5 ] Checking disclosure & forms...".bright_white());
    let disclosure_findings = checks::disclosure::check(&client, base_url.as_str()).await;
    println!("        {} disclosure finding(s)", disclosure_findings.len());
    all_findings.extend(disclosure_findings);

    for url in &urls {
        let form_findings = checks::forms::check(&client, url).await;
        all_findings.extend(form_findings);
    }

    // Phase 6–8: Active injection probes (opt-in with --active)
    if args.active {
        let url_list: Vec<String> = urls.iter().cloned().collect();

        println!("{}", "[ 6/8 ] Probing for reflected XSS...".bright_white());
        let xss_findings = checks::xss::check(&client, &url_list, args.delay).await;
        println!("        {} finding(s)", xss_findings.len());
        all_findings.extend(xss_findings);

        println!("{}", "[ 7/8 ] Probing for SQL injection...".bright_white());
        let sqli_findings = checks::sqli::check(&client, &url_list, args.delay).await;
        println!("        {} finding(s)", sqli_findings.len());
        all_findings.extend(sqli_findings);

        println!("{}", "[ 8/8 ] Probing for open redirects...".bright_white());
        let redirect_findings =
            checks::open_redirect::check(&client, &url_list, args.delay).await;
        println!("        {} finding(s)", redirect_findings.len());
        all_findings.extend(redirect_findings);
    }

    let duration = start.elapsed().as_secs_f64();

    // Sort by severity (Critical first)
    all_findings.sort_by(|a, b| a.severity.cmp(&b.severity));

    let report = Report {
        target: base_url.to_string(),
        findings: all_findings,
        scanned_urls: urls.len(),
        duration_secs: duration,
    };

    report.print_terminal();

    if let Some(out_path) = args.output {
        match std::fs::write(&out_path, report.to_json()) {
            Ok(_) => println!("  JSON report saved to: {}", out_path.green()),
            Err(e) => eprintln!("  Failed to write JSON: {e}"),
        }
    }
}
