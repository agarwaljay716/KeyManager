use crate::crypto::{evaluate_password_strength, sha256_bytes};
use crate::models::{CredentialView, SecurityFinding, SecurityReport};
use std::collections::HashMap;

pub fn analyze_credentials(credentials: &[CredentialView]) -> SecurityReport {
    let total_credentials = credentials.len();
    let mut weak_count = 0usize;
    let mut empty_password_count = 0usize;
    let mut missing_username_count = 0usize;
    let mut missing_url_count = 0usize;

    // Group non-empty passwords by SHA-256 digest in memory to detect duplicates/reuse
    // without copying plaintext passwords into map keys.
    let mut pw_hash_counts: HashMap<[u8; 32], usize> = HashMap::new();
    for entry in credentials {
        if !entry.password.is_empty() {
            let digest = sha256_bytes(entry.password.as_bytes());
            *pw_hash_counts.entry(digest).or_insert(0) += 1;
        }
    }

    let duplicate_count = pw_hash_counts.values().filter(|&&c| c > 1).count();
    let mut reused_count = 0usize;
    let mut findings = Vec::new();

    for entry in credentials {
        let mut issues = Vec::new();
        let mut high = false;
        let mut medium = false;

        if entry.password.is_empty() {
            empty_password_count += 1;
            issues.push("Empty password".to_string());
            high = true;
        } else {
            let strength = evaluate_password_strength(&entry.password);
            if strength.score <= 2 {
                weak_count += 1;
                issues.push(format!("Weak password ({})", strength.label));
                if strength.score <= 1 {
                    high = true;
                } else {
                    medium = true;
                }
            }

            let digest = sha256_bytes(entry.password.as_bytes());
            if pw_hash_counts.get(&digest).copied().unwrap_or(0) > 1 {
                reused_count += 1;
                issues.push("Reused password across multiple entries".to_string());
                high = true;
            }
        }

        if entry.username.trim().is_empty() && entry.email.trim().is_empty() {
            missing_username_count += 1;
            issues.push("Missing username or email".to_string());
            medium = true;
        }

        if entry.url.trim().is_empty() {
            missing_url_count += 1;
            issues.push("Missing website/application URL".to_string());
        }

        if !issues.is_empty() {
            let severity = if high {
                "high"
            } else if medium {
                "medium"
            } else {
                "low"
            }
            .to_string();

            findings.push(SecurityFinding {
                entry_id: entry.id.clone(),
                site_name: entry.site_name.clone(),
                category: entry.category.clone(),
                issues,
                severity,
            });
        }
    }

    let attention_count = findings.len();

    let security_score = if total_credentials == 0 {
        100
    } else {
        let mut penalty = 0i32;
        penalty += (empty_password_count as i32) * 20;
        penalty += (weak_count as i32) * 12;
        penalty += (reused_count as i32) * 10;
        penalty += (missing_username_count as i32) * 4;
        penalty += (missing_url_count as i32) * 2;
        let normalized = (penalty * 100) / ((total_credentials as i32) * 25).max(100);
        (100 - normalized).clamp(0, 100) as u8
    };

    SecurityReport {
        total_credentials,
        weak_count,
        reused_count,
        duplicate_count,
        empty_password_count,
        missing_username_count,
        missing_url_count,
        attention_count,
        security_score,
        findings,
    }
}
