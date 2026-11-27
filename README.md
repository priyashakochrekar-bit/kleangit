# 🛡️ KleanGit — DevSecOps CLI & Pre-Commit Guard

**KleanGit** is a fast, offline-first DevSecOps CLI tool built in **Java 17** with **Maven** and **Picocli**. It stops leaked secrets, repository bloat, and unused dependencies *before* code ever leaves your machine.

---

## ✨ Core Features

1. **Context-Aware Secret Scanner (`secrets`)**
   - 13 named regex rules (AWS, Stripe, GitHub PAT, Slack, JWT, Google API Key, PEM private keys, DB connection strings, Twilio, SendGrid, hardcoded passwords/API keys).
   - **Shannon Entropy** analysis (`> 4.5`, length `>= 20`) gated to assignment contexts (`=`, `:`, `.env`), ignoring UUIDs, MD5/SHA hashes, and URLs.
   - False-positive suppression via `kleangit-ignore` inline tags and placeholder allowlist.
2. **File Bloat Scanner & `.gitignore` Auto-Fixer (`bloat`)**
   - Flags files `> 5 MB` or blacklisted extensions (`.sql`, `.zip`, `.exe`, `.class`, `.mp4`, `.jar`, `.log`, `.bak`).
   - `--fix` interactively appends glob patterns to `.gitignore` without duplicates.
3. **Smart Unused Dependency Scanner (`deps`)**
   - **Maven (`pom.xml`):** Parses dependencies, skips `runtime`/`test`/`provided` scopes and unimported runtime libraries (`lombok`, `postgresql`, `spring-boot-starter-*`, `junit-*`).
   - **Node.js (`package.json`):** Scans `.js`, `.jsx`, `.ts`, `.tsx` imports and `require(...)` calls.
4. **Git Pre-Commit Hook & CI/CD Ready**
   - `kleangit install-hook` installs `.git/hooks/pre-commit` running `scan --staged`.
   - `kleangit scan --history` audits the last 50 commit diffs.
   - `--format sarif` exports **SARIF v2.1.0 JSON** for GitHub Code Scanning.
   - Exit codes: `0` (Clean), `1` (Critical / `--fail-on-warn`), `2` (Warnings only).
5. **Interactive Web Playground (`web`)**
   - `kleangit web` launches a live browser UI powered by Java's built-in `HttpServer`.

---

## 🚀 Quick Start

```bash
# Build executable fat JAR
mvn clean package

# Scan current directory
java -jar target/kleangit.jar scan .

# Scan only Git-staged files
java -jar target/kleangit.jar scan --staged

# Audit last 50 commits for deleted secrets
java -jar target/kleangit.jar scan . --history

# Auto-fix file bloat in .gitignore
java -jar target/kleangit.jar scan . --modules bloat --fix

# Install pre-commit hook
java -jar target/kleangit.jar install-hook

# Launch interactive web playground (http://localhost:8080)
java -jar target/kleangit.jar web
```

---

## 🌐 Live Demo Deployment

- **1-Click Browser Terminal:** [Open in GitHub Codespaces](https://codespaces.new/priyashakochrekar-bit/kleangit)
- **Deploy Web Playground (Render / Railway):** Connect this repository using the included `Dockerfile`. It automatically listens on `$PORT` (default `8080`) and serves the interactive UI at `/`.
