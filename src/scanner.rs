use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use walkdir::{DirEntry, WalkDir};

use crate::rules::{mask_secret, Rule};

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "dist"];
const BINARY_SNIFF_BYTES: usize = 8192;

#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub path: PathBuf,
    pub line: usize,
    pub rule: &'static str,
    pub masked: String,
}

pub fn scan_directory(root: &Path, rules: &[Rule]) -> io::Result<Vec<Finding>> {
    let mut findings = Vec::new();

    if let Some(env_finding) = check_unignored_env(root)? {
        findings.push(env_finding);
    }

    let walker = WalkDir::new(root)
        .into_iter()
        .filter_entry(|entry| !should_skip_dir(entry, root));

    for entry_res in walker {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };

        if !entry.file_type().is_file() {
            continue;
        }

        let path = entry.path();
        if is_binary_file(path)? {
            continue;
        }

        let content = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::InvalidData => continue,
            Err(err) => return Err(err),
        };

        let display_path = path.strip_prefix(root).unwrap_or(path).to_path_buf();
        findings.extend(scan_content(&display_path, &content, rules));
    }

    Ok(findings)
}

fn should_skip_dir(entry: &DirEntry, root: &Path) -> bool {
    if entry.path() == root || !entry.file_type().is_dir() {
        return false;
    }
    entry
        .file_name()
        .to_str()
        .is_some_and(|name| SKIP_DIRS.contains(&name))
}

fn is_binary_file(path: &Path) -> io::Result<bool> {
    let mut file = File::open(path)?;
    let mut buffer = [0u8; BINARY_SNIFF_BYTES];
    let bytes_read = file.read(&mut buffer)?;
    Ok(buffer[..bytes_read].contains(&0))
}

fn check_unignored_env(root: &Path) -> io::Result<Option<Finding>> {
    let env_path = root.join(".env");
    if !env_path.is_file() {
        return Ok(None);
    }

    let gitignore_path = root.join(".gitignore");
    let is_ignored = match fs::read_to_string(&gitignore_path) {
        Ok(content) => gitignore_covers_env(&content),
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => return Err(err),
    };

    if is_ignored {
        Ok(None)
    } else {
        Ok(Some(Finding {
            path: PathBuf::from(".env"),
            line: 0,
            rule: "UNIGNORED_ENV_FILE",
            masked: ".env is not listed in .gitignore".to_string(),
        }))
    }
}

pub fn gitignore_covers_env(gitignore_content: &str) -> bool {
    let mut ignored = false;
    for raw_line in gitignore_content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(negated) = line.strip_prefix('!') {
            if matches_env_pattern(negated.trim()) {
                ignored = false;
            }
        } else if matches_env_pattern(line) {
            ignored = true;
        }
    }
    ignored
}

fn matches_env_pattern(pattern: &str) -> bool {
    matches!(
        pattern,
        ".env" | "/.env" | "*.env" | ".env*" | "/.env*" | "**/.env"
    )
}

pub fn scan_content(path: &Path, content: &str, rules: &[Rule]) -> Vec<Finding> {
    let mut findings = Vec::new();

    for (idx, line) in content.lines().enumerate() {
        let mut specific_matched = false;

        for rule in rules {
            if rule.name == "GENERIC_SECRET" && specific_matched {
                continue;
            }

            for caps in rule.pattern.captures_iter(line) {
                let raw_secret = caps
                    .get(1)
                    .or_else(|| caps.get(0))
                    .map(|m| m.as_str())
                    .unwrap_or_default();

                if rule.name != "GENERIC_SECRET" {
                    specific_matched = true;
                }

                findings.push(Finding {
                    path: path.to_path_buf(),
                    line: idx + 1,
                    rule: rule.name,
                    masked: mask_secret(raw_secret),
                });
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::default_rules;

    #[test]
    fn detects_and_masks_dummy_token() {
        let rules = default_rules().expect("default rules should compile");
        let sample = "APP_NAME=demo\nAPI_KEY=\"FAKE_KEY_TEST_123456\"\n";
        let findings = scan_content(Path::new("config.txt"), sample, &rules);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, PathBuf::from("config.txt"));
        assert_eq!(findings[0].line, 2);
        assert_eq!(findings[0].rule, "GENERIC_SECRET");
        assert_eq!(findings[0].masked, "FAK****3456");
        assert!(!findings[0].masked.contains("FAKE_KEY_TEST_123456"));
    }

    #[test]
    fn gitignore_env_detection() {
        assert!(!gitignore_covers_env("/target\nnode_modules/\n"));
        assert!(gitignore_covers_env("/target\n.env\n"));
        assert!(gitignore_covers_env("*.env\n"));
        assert!(!gitignore_covers_env(".env\n!.env\n"));
    }
}
