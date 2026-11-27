package com.kleangit.scanner;

import com.kleangit.model.Finding;
import com.kleangit.model.Severity;

import java.io.IOException;
import java.nio.charset.MalformedInputException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Module A: Context-Aware Secret Scanner.
 * Scans files for 13 named regex rules plus Shannon entropy analysis.
 */
public class SecretScanner implements Scanner {

    /** Directories to always skip. */
    private static final Set<String> SKIP_DIRS = Set.of(
        ".git", "node_modules", "target", "build", ".idea", ".gradle", "__pycache__"
    );

    /** Placeholder words to suppress false positives (lowercase). */
    private static final Set<String> PLACEHOLDER_WORDS = Set.of(
        "example", "test", "dummy", "xxxx", "changeme", "your_api_key", "placeholder"
    );

    /** Inline ignore tag. */
    private static final String IGNORE_TAG = "kleangit-ignore";

    /** Named regex rules, each with (ruleId, ruleName, compiled pattern). */
    private static final List<SecretRule> RULES = List.of(
        new SecretRule("SEC001", "AWS Access Key ID",
            Pattern.compile("AKIA[0-9A-Z]{16}")),
        new SecretRule("SEC002", "AWS Secret Access Key",
            Pattern.compile("(?i)aws[_\\s]*secret[_\\s]*access[_\\s]*key\\s*[:=]\\s*[A-Za-z0-9/+=]{40}")),
        new SecretRule("SEC003", "Stripe Secret Key",
            Pattern.compile("sk_(live|test)_[0-9a-zA-Z]{24,}")),
        new SecretRule("SEC004", "GitHub Personal Access Token",
            Pattern.compile("(ghp_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})")),
        new SecretRule("SEC005", "Slack Bot/User Token",
            Pattern.compile("xox[bp]-[0-9]{10,}-[a-zA-Z0-9\\-]+")),
        new SecretRule("SEC006", "JSON Web Token",
            Pattern.compile("eyJ[A-Za-z0-9_-]+\\.eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+")),
        new SecretRule("SEC007", "Google API Key",
            Pattern.compile("AIza[0-9A-Za-z_-]{35}")),
        new SecretRule("SEC008", "PEM Private Key",
            Pattern.compile("-----BEGIN\\s+(?:RSA |EC |OPENSSH |PRIVATE )?(?:PRIVATE )?KEY-----")),
        new SecretRule("SEC009", "Hardcoded Password",
            Pattern.compile("(?i)password\\s*[:=]\\s*[\"'][^\"']+[\"']")),
        new SecretRule("SEC010", "Generic API Key/Secret Assignment",
            Pattern.compile("(?i)(?:api_key|api_secret|secret_key|access_token)\\s*[:=]\\s*[\"'][^\"']{8,}[\"']")),
        new SecretRule("SEC011", "Database Connection String",
            Pattern.compile("(?:jdbc:[a-z]+:|mongodb\\+srv://|postgres://|mysql://)[^\\s\"']+")),
        new SecretRule("SEC012", "Twilio API Key",
            Pattern.compile("SK[0-9a-fA-F]{32}")),
        new SecretRule("SEC013", "SendGrid API Key",
            Pattern.compile("SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}"))
    );

    /** Pattern for extracting high-randomness tokens for entropy analysis. */
    private static final Pattern TOKEN_PATTERN = Pattern.compile("[A-Za-z0-9/+=_-]{20,}");

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();

        // If we have diff content (--history mode), scan that
        if (context.hasDiffContent()) {
            scanDiffContent(context.getDiffContent(), findings);
            return findings;
        }

        // Get files to scan
        List<Path> files;
        if (context.hasFileList()) {
            files = context.getFilesToScan();
        } else {
            files = collectFiles(context.getRootPath());
        }

        for (Path file : files) {
            scanFile(file, context.getRootPath(), findings);
        }

        return findings;
    }

    /**
     * Scan git diff content (from --history).
     */
    private void scanDiffContent(List<String> diffLines, List<Finding> findings) {
        String currentFile = "unknown";
        int lineNumber = 0;

        for (String line : diffLines) {
            // Track file name from diff headers
            if (line.startsWith("+++ b/")) {
                currentFile = line.substring(6);
                lineNumber = 0;
                continue;
            }
            if (line.startsWith("@@ ")) {
                // Parse line number from hunk header
                Matcher m = Pattern.compile("\\+(\\d+)").matcher(line);
                if (m.find()) {
                    lineNumber = Integer.parseInt(m.group(1));
                }
                continue;
            }
            // Only scan added lines
            if (line.startsWith("+") && !line.startsWith("+++")) {
                String content = line.substring(1);
                lineNumber++;
                scanLine(content, currentFile, lineNumber, findings);
            } else if (!line.startsWith("-")) {
                lineNumber++;
            }
        }
    }

    /**
     * Collect all text files under rootPath, skipping binary and excluded dirs.
     */
    private List<Path> collectFiles(Path rootPath) {
        List<Path> files = new ArrayList<>();
        try {
            Files.walkFileTree(rootPath, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                    String name = dir.getFileName().toString();
                    if (SKIP_DIRS.contains(name)) {
                        return FileVisitResult.SKIP_SUBTREE;
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    if (!isBinaryFile(file)) {
                        files.add(file);
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path file, IOException exc) {
                    return FileVisitResult.CONTINUE;
                }
            });
        } catch (IOException e) {
            // Silently skip inaccessible paths
        }
        return files;
    }

    /**
     * Scan a single file line-by-line.
     */
    private void scanFile(Path file, Path rootPath, List<Finding> findings) {
        try {
            List<String> lines = Files.readAllLines(file);
            String relativePath = rootPath.relativize(file).toString().replace('\\', '/');
            String fileName = file.getFileName().toString();

            for (int i = 0; i < lines.size(); i++) {
                String line = lines.get(i);
                scanLine(line, relativePath, i + 1, findings);

                // Entropy check
                checkEntropy(line, relativePath, fileName, i + 1, findings);
            }
        } catch (MalformedInputException e) {
            // Binary file — skip silently
        } catch (IOException e) {
            // Skip unreadable files
        }
    }

    /**
     * Scan a single line against all regex rules.
     */
    private void scanLine(String line, String filePath, int lineNumber, List<Finding> findings) {
        // Skip lines with ignore tag
        if (line.contains(IGNORE_TAG)) return;

        for (SecretRule rule : RULES) {
            Matcher matcher = rule.pattern().matcher(line);
            if (matcher.find()) {
                String matchedValue = matcher.group();

                // Check placeholder allowlist
                if (isPlaceholder(matchedValue)) continue;

                findings.add(new Finding(
                    rule.id(), rule.name(), Severity.CRITICAL,
                    filePath, lineNumber,
                    "Potential " + rule.name() + " detected",
                    maskSecret(matchedValue)
                ));
            }
        }
    }

    /**
     * Check Shannon entropy for high-randomness tokens in assignment contexts.
     */
    private void checkEntropy(String line, String filePath, String fileName,
                               int lineNumber, List<Finding> findings) {
        // Skip lines with ignore tag
        if (line.contains(IGNORE_TAG)) return;

        // Only check in assignment context or .env files
        if (!EntropyCalculator.isAssignmentContext(line) &&
            !EntropyCalculator.isDotEnvFile(fileName)) {
            return;
        }

        Matcher tokenMatcher = TOKEN_PATTERN.matcher(line);
        while (tokenMatcher.find()) {
            String token = tokenMatcher.group();

            // Skip UUIDs, hex hashes, and URLs
            if (EntropyCalculator.isUUID(token)) continue;
            if (EntropyCalculator.isHexHash(token)) continue;
            if (EntropyCalculator.isURL(token)) continue;
            if (isPlaceholder(token)) continue;

            double entropy = EntropyCalculator.calculate(token);
            if (entropy > 4.5) {
                // Avoid duplicate if already matched by a regex rule
                boolean alreadyFound = findings.stream().anyMatch(f ->
                    f.getFilePath().equals(filePath) && f.getLine() == lineNumber &&
                    f.getSeverity() == Severity.CRITICAL);
                if (!alreadyFound) {
                    findings.add(new Finding(
                        "SEC-ENTROPY", "High-Entropy String", Severity.CRITICAL,
                        filePath, lineNumber,
                        String.format("High-entropy string detected (entropy=%.2f)", entropy),
                        maskSecret(token)
                    ));
                }
            }
        }
    }

    /**
     * Check if a matched value contains a placeholder word.
     */
    private boolean isPlaceholder(String value) {
        String lower = value.toLowerCase();
        for (String placeholder : PLACEHOLDER_WORDS) {
            if (lower.contains(placeholder)) return true;
        }
        return false;
    }

    /**
     * Mask a secret value for safe display, showing first and last 4 chars.
     */
    private String maskSecret(String secret) {
        if (secret.length() <= 8) return "****";
        return secret.substring(0, 4) + "..." + secret.substring(secret.length() - 4);
    }

    /**
     * Basic binary file detection: check for null bytes in first 512 bytes.
     */
    private boolean isBinaryFile(Path file) {
        try {
            byte[] bytes = new byte[512];
            try (var is = Files.newInputStream(file)) {
                int read = is.read(bytes);
                if (read <= 0) return false;
                for (int i = 0; i < read; i++) {
                    if (bytes[i] == 0) return true;
                }
            }
            return false;
        } catch (IOException e) {
            return true; // If we can't read it, treat as binary
        }
    }

    /** Internal record for a named regex rule. */
    record SecretRule(String id, String name, Pattern pattern) {}
}
