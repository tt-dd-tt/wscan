use std::collections::HashMap;

use chrono::Utc;
use colored::Colorize;

use crate::finding::{Finding, Severity};

pub struct Report {
    pub target: String,
    pub findings: Vec<Finding>,
    pub scanned_urls: usize,
    pub duration_secs: f64,
}

impl Report {
    pub fn print_terminal(&self) {
        println!();
        println!("{}", "═".repeat(70).bright_white());
        println!("{}", " WEB VULNERABILITY SCANNER — REPORT".bright_white().bold());
        println!("{}", "═".repeat(70).bright_white());
        println!("  Target  : {}", self.target.cyan());
        println!("  URLs    : {}", self.scanned_urls);
        println!("  Time    : {:.2}s", self.duration_secs);
        println!("  Date    : {}", Utc::now().format("%Y-%m-%d %H:%M UTC"));
        println!("{}", "─".repeat(70));

        if self.findings.is_empty() {
            println!("{}", "  No findings. Site looks clean for passive checks.".green());
            println!("{}", "─".repeat(70));
            return;
        }

        let mut by_severity: HashMap<String, Vec<&Finding>> = HashMap::new();
        for f in &self.findings {
            by_severity
                .entry(f.severity.to_string())
                .or_default()
                .push(f);
        }

        for sev in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ] {
            let key = sev.to_string();
            let Some(group) = by_severity.get(&key) else { continue };
            let label = format!("  [{key}] — {} finding(s)", group.len());
            println!("{}", label.color(sev.color()).bold());
            println!("{}", "─".repeat(70));

            for f in group {
                println!("  {}", f.title.bold());
                println!("  URL: {}", f.url.dimmed());
                println!("  {}", f.description);
                if let Some(ev) = &f.evidence {
                    println!("  Evidence: {}", ev.yellow());
                }
                println!("  Remediation: {}", f.remediation.green());
                println!();
            }
        }

        println!("{}", "═".repeat(70).bright_white());
        println!(
            "  Summary: {} total findings",
            self.findings.len()
        );

        let counts: Vec<String> = [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ]
        .iter()
        .filter_map(|s| {
            let c = self.findings.iter().filter(|f| f.severity == *s).count();
            if c > 0 {
                Some(format!("{s}: {c}").color(s.color()).to_string())
            } else {
                None
            }
        })
        .collect();

        println!("  {}", counts.join("  |  "));
        println!("{}", "═".repeat(70).bright_white());
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(&serde_json::json!({
            "target": self.target,
            "scanned_urls": self.scanned_urls,
            "duration_secs": self.duration_secs,
            "generated_at": Utc::now().to_rfc3339(),
            "finding_count": self.findings.len(),
            "findings": self.findings,
        }))
        .unwrap_or_default()
    }
}
