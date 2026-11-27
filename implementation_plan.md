# KleanGit — Implementation Plan

## 1. Overview

**KleanGit** is a production-ready DevSecOps CLI tool built in Java 17 with Maven and Picocli.  
It scans repositories for leaked secrets, file bloat, and unused dependencies, outputting colour-coded terminal reports or SARIF 2.1.0 JSON for CI integration.

---

## 2. Architecture

```mermaid
flowchart TD
    CLI["CLI Layer (Picocli)\nKleanGitApp / ScanCommand / InstallHookCommand"]
    CLI --> SM["Scan Orchestrator\n(ScanCommand.call)"]
    SM --> A["Module A\nSecretScanner + EntropyCalculator"]
    SM --> B["Module B\nFileBloatScanner"]
    SM --> C["Module C\nDependencyScanner"]
    SM --> GH["GitHelper\n--staged / --history"]
    A --> M["Finding Model"]
    B --> M
    C --> M
    M --> CR["ConsoleReporter (ANSI)"]
    M --> SR["SarifReporter (JSON)"]
    SM --> FIX["GitIgnoreFixer\n(--fix)"]
    CLI --> HI["HookInstaller\n(install-hook)"]
```

### Design Principles

| Principle | How Applied |
|---|---|
| Single Responsibility | Each scanner module is its own class with a `Scanner` interface |
| Open/Closed | New rules are added by extending the regex list or implementing `Scanner` |
| Dependency Inversion | `ScanCommand` depends on the `Scanner` interface, not concrete scanners |
| Testability | All scanners are pure functions; Git interactions are isolated in `GitHelper` |

---

## 3. Package Layout

```
com.kleangit
├── KleanGitApp.java               ← Picocli @Command root, Main-Class
├── command/
│   ├── ScanCommand.java            ← `kleangit scan` subcommand
│   └── InstallHookCommand.java     ← `kleangit install-hook` subcommand
├── model/
│   ├── Finding.java                ← A single scan finding (file, line, rule, severity, message)
│   ├── Severity.java               ← Enum: CRITICAL, WARNING, INFO
│   └── ScanResult.java             ← Aggregated list of findings + summary
├── scanner/
│   ├── Scanner.java                ← Interface: List<Finding> scan(ScanContext)
│   ├── ScanContext.java            ← Holds root path, file list, options
│   ├── SecretScanner.java          ← 13 named regex rules
│   ├── EntropyCalculator.java      ← Shannon entropy + context-aware gating
│   ├── FileBloatScanner.java       ← Size + extension blacklist
│   └── DependencyScanner.java      ← Maven + Node.js unused dep detection
├── git/
│   ├── GitHelper.java              ← --staged / --history via ProcessBuilder
│   └── HookInstaller.java         ← Writes .git/hooks/pre-commit
├── fixer/
│   └── GitIgnoreFixer.java         ← Interactive .gitignore patching
└── report/
    ├── ConsoleReporter.java        ← ANSI colour output
    └── SarifReporter.java          ← SARIF v2.1.0 JSON output
```

---

## 4. Maven Setup (`pom.xml`)

| Coordinate | Purpose |
|---|---|
| `info.picocli:picocli:4.7.6` | CLI framework |
| `com.fasterxml.jackson.core:jackson-databind:2.17.0` | JSON read/write for `package.json` and SARIF output |
| `org.junit.jupiter:junit-jupiter:5.10.2` | Unit testing |
| `maven-shade-plugin` | Produces `target/kleangit.jar` fat JAR |
| `maven-compiler-plugin` | Java 17 source/target, Picocli annotation processor |

---

## 5. Module Details

### Module A — Secret Scanner

**13 Named Regex Rules** (compiled once, applied line-by-line):

| # | Name | Pattern (simplified) |
|---|---|---|
| 1 | AWS Access Key ID | `AKIA[0-9A-Z]{16}` |
| 2 | AWS Secret Access Key | `(?i)aws_secret_access_key\s*[:=]\s*[A-Za-z0-9/+=]{40}` |
| 3 | Stripe Secret Key | `(?:sk_live\|sk_test)_[0-9a-zA-Z]{24,}` |
| 4 | GitHub PAT | `(?:ghp\|github_pat)_[A-Za-z0-9_]{36,}` |
| 5 | Slack Token | `xox[bp]-[0-9]{10,}-[a-zA-Z0-9-]+` |
| 6 | JWT | `eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+` |
| 7 | Google API Key | `AIza[0-9A-Za-z_-]{35}` |
| 8 | PEM Private Key | `-----BEGIN\s+(RSA\|EC\|OPENSSH\|PRIVATE)\s+KEY-----` |
| 9 | Hardcoded Password | `(?i)password\s*[:=]\s*["'][^"']+["']` |
| 10 | Generic API Key/Secret | `(?i)(?:api_key\|api_secret\|secret_key\|access_token)\s*[:=]\s*["'][^"']{8,}["']` |
| 11 | DB Connection String | `(?:jdbc:[a-z]+:\|mongodb\+srv://\|postgres://\|mysql://)[^\s"']+` |
| 12 | Twilio API Key | `SK[0-9a-fA-F]{32}` |
| 13 | SendGrid API Key | `SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}` |

**Context-Aware Entropy:**
- Extract tokens ≥ 20 chars matching `[A-Za-z0-9/+=_-]+`.
- Calculate Shannon entropy; alert if > 4.5.
- Only in assignment context: `=`, `:`, `.env` file, JSON/YAML value position.
- Exclude: standard UUIDs (`8-4-4-4-12` hex), SHA-256/MD5 hex hashes, URLs (`http(s)://`).

**False-Positive Suppression:**
- Skip lines with `kleangit-ignore` tag.
- Placeholder allowlist: `example`, `test`, `dummy`, `xxxx`, `changeme`, `your_api_key`, `placeholder`.

### Module B — File Bloat Scanner

- Blacklisted extensions: `.sql`, `.zip`, `.exe`, `.class`, `.mp4`, `.jar`, `.log`, `.bak`.
- Size threshold: 5 MB.
- **Auto-fixer** (`--fix`): prompt user per finding, append glob/path to `.gitignore` (dedup check).

### Module C — Dependency Scanner

**Maven path:**
1. Parse `pom.xml` via DOM → extract `(groupId, artifactId, scope)`.
2. Walk `src/` for `.java` files → collect all `import` FQCNs.
3. Map artifact → expected package prefix (`groupId` heuristic + built-in map).
4. Skip runtime/test/provided scopes; skip allowlisted artifacts.

**Node.js path:**
1. Parse `package.json` via Jackson → extract `dependencies` keys.
2. Walk project for `.js`, `.jsx`, `.ts`, `.tsx` → match `require('pkg')` and `import ... from 'pkg'`.
3. Report unreferenced packages.

**Built-in Allowlist:** `lombok`, `mysql-connector-java`, `postgresql`, `slf4j-simple`, `slf4j-api`, `logback-*`, `spring-boot-starter-*`, `junit-*`, `h2`, `jackson-*`, `hibernate-*`.

---

## 6. Reporting

### Console (ANSI)
```
🔴 SECRET [AWS Access Key ID]  src/Config.java:42
   → AKIA1234567890ABCDEF
🟡 BLOAT   [Large file > 5 MB]  data/dump.sql  (12.3 MB)
🟢 CLEAN   No unused dependencies found.
```

Colour codes: `\033[31m` red, `\033[33m` yellow, `\033[32m` green, `\033[0m` reset.  
`--no-color` strips all ANSI codes.

### SARIF v2.1.0
- Schema: `https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json`
- One `run` with tool name `KleanGit`, version from `pom.xml`.
- Each finding maps to a `result` with `ruleId`, `message`, `level`, and `physicalLocation`.

---

## 7. Exit Code Contract

| Code | Meaning | Triggered By |
|---|---|---|
| `0` | Clean | No findings of any severity |
| `1` | Critical | At least one CRITICAL finding (secrets) |
| `2` | Warnings only | Only WARNING findings; promoted to `1` if `--fail-on-warn` |

---

## 8. `install-hook` Behaviour

1. Verify `.git/` exists in target directory.
2. Write `.git/hooks/pre-commit`:
   ```bash
   #!/bin/sh
   java -jar "<absolute-path>/kleangit.jar" scan --staged
   exit $?
   ```
3. Set executable bit via `File.setExecutable(true)`.
4. Print success/failure message.

---

## 9. Verification Steps

| # | Verification | Command |
|---|---|---|
| 1 | Compile & package | `mvn clean package` |
| 2 | Unit tests pass | `mvn test` (JUnit 5 — secrets, bloat, deps, SARIF) |
| 3 | Fat JAR runs | `java -jar target/kleangit.jar --help` |
| 4 | Self-scan | `java -jar target/kleangit.jar scan .` |
| 5 | SARIF output | `java -jar target/kleangit.jar scan . --format sarif --output kleangit.sarif` |
| 6 | Hook install | `java -jar target/kleangit.jar install-hook` |

---

## 10. Test Matrix (JUnit 5)

| Test Class | Covers |
|---|---|
| `SecretScannerTest` | All 13 regex rules, false-positive suppression, kleangit-ignore, placeholder allowlist |
| `EntropyCalculatorTest` | Shannon entropy calculation, context gating, UUID/hash/URL exclusion |
| `FileBloatScannerTest` | Extension blacklist, size threshold |
| `DependencyScannerTest` | Maven XML parsing, Node.js JSON parsing, scope/allowlist filtering |
| `GitIgnoreFixerTest` | Deduplication, appending patterns |
| `SarifReporterTest` | Valid SARIF JSON structure |
| `ConsoleReporterTest` | ANSI output, --no-color mode |

---

## 11. File Delivery Order

1. `pom.xml`
2. Model classes (`Severity`, `Finding`, `ScanResult`)
3. `Scanner` interface + `ScanContext`
4. `SecretScanner` + `EntropyCalculator`
5. `FileBloatScanner`
6. `DependencyScanner`
7. `GitHelper` + `HookInstaller`
8. `GitIgnoreFixer`
9. `ConsoleReporter` + `SarifReporter`
10. `ScanCommand` + `InstallHookCommand`
11. `KleanGitApp`
12. All test classes
13. Build & self-scan verification
