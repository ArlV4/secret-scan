use regex::Regex;

pub struct Rule {
    pub name: &'static str,
    pub pattern: Regex,
}

pub fn default_rules() -> Result<Vec<Rule>, regex::Error> {
    let definitions: &[(&'static str, &str)] = &[
        ("AWS_ACCESS_KEY", r"\bAKIA[0-9A-Z]{16}\b"),
        (
            "GITHUB_TOKEN",
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b",
        ),
        (
            "OPENAI_API_KEY",
            r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b",
        ),
        ("GOOGLE_API_KEY", r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        // Capture group isolates the assigned secret value so masking hides only the value.
        (
            "GENERIC_SECRET",
            r#"(?i)\b[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD)\b\s*[:=]\s*["']?([A-Za-z0-9_\-./+=]{8,})["']?"#,
        ),
    ];

    definitions
        .iter()
        .map(|(name, raw)| {
            Ok(Rule {
                name,
                pattern: Regex::new(raw)?,
            })
        })
        .collect()
}

pub fn mask_secret(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 7 {
        return "****".to_string();
    }
    let prefix: String = chars[..3].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}****{suffix}")
}
