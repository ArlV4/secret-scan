# secret-scan

A lightweight Rust CLI tool to scan repositories for accidentally exposed secrets (API keys, tokens, hashes, and credentials) before you `git push`.

## Features
- Fast local scanning written in Rust
- Rule-based pattern matching (`src/rules.rs`) for common API keys and secrets
- Simple CLI workflow designed for pre-push hygiene

## Project Structure
- `src/main.rs` — CLI entry point
- `src/scanner.rs` — File scanning engine
- `src/rules.rs` — Secret detection rules & patterns

## Usage

### Run directly with Cargo
```bash
cargo run
