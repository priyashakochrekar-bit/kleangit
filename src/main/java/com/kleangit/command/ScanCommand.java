package com.kleangit.command;

import com.kleangit.fixer.GitIgnoreFixer;
import com.kleangit.git.GitHelper;
import com.kleangit.model.Finding;
import com.kleangit.model.ScanResult;
import com.kleangit.model.Severity;
import com.kleangit.report.ConsoleReporter;
import com.kleangit.report.SarifReporter;
import com.kleangit.scanner.*;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import java.io.File;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.Callable;

/**
 * The `kleangit scan` subcommand.
 */
@Command(
    name = "scan",
    description = "Scan a directory for secrets, bloat, and unused dependencies.",
    mixinStandardHelpOptions = true
)
public class ScanCommand implements Callable<Integer> {

    @Parameters(
        index = "0",
        defaultValue = ".",
        description = "Path to scan (defaults to current directory)."
    )
    private File path;

    @Option(names = "--staged", description = "Scan only Git-staged files for fast pre-commit execution.")
    private boolean staged;

    @Option(names = "--history", description = "Scan recent Git commit diffs (last 50 commits) for secrets.")
    private boolean history;

    @Option(
        names = "--modules",
        split = ",",
        description = "Modules to run: secrets, bloat, deps. Runs all by default."
    )
    private List<String> modules;

    @Option(names = "--format", defaultValue = "text", description = "Output format: text or sarif (default: text).")
    private String format;

    @Option(names = "--output", description = "Output file path (for SARIF format).")
    private File outputFile;

    @Option(names = "--fix", description = "Enable interactive .gitignore auto-fixing for bloat findings.")
    private boolean fix;

    @Option(names = "--no-color", description = "Disable ANSI colour output for CI/CD logs.")
    private boolean noColor;

    @Option(names = "--fail-on-warn", description = "Treat warnings as failures (exit code 1 instead of 2).")
    private boolean failOnWarn;

    @Override
    public Integer call() {
        try {
            Path rootPath = path.toPath().toAbsolutePath().normalize();

            // Determine which modules to run
            Set<String> enabledModules = getEnabledModules();

            // Build scan context
            List<Path> filesToScan = null;
            List<String> diffContent = null;

            if (staged) {
                try {
                    filesToScan = GitHelper.getStagedFiles(rootPath);
                    if (filesToScan.isEmpty()) {
                        System.out.println("No staged files to scan.");
                        return 0;
                    }
                } catch (Exception e) {
                    System.err.println("Error getting staged files: " + e.getMessage());
                    return 1;
                }
            }

            if (history) {
                try {
                    diffContent = GitHelper.getHistoryDiff(rootPath, 50);
                } catch (Exception e) {
                    System.err.println("Error reading git history: " + e.getMessage());
                    return 1;
                }
            }

            ScanContext context = new ScanContext(rootPath, filesToScan, diffContent, fix);
            ScanResult result = new ScanResult();

            // Run enabled modules
            if (enabledModules.contains("secrets")) {
                SecretScanner secretScanner = new SecretScanner();
                result.addAll(secretScanner.scan(context));
            }

            if (enabledModules.contains("bloat") && !history) {
                FileBloatScanner bloatScanner = new FileBloatScanner();
                List<Finding> bloatFindings = bloatScanner.scan(context);
                result.addAll(bloatFindings);

                // Handle --fix for bloat findings
                if (fix && !bloatFindings.isEmpty()) {
                    handleBloatFix(rootPath, bloatFindings);
                }
            }

            if (enabledModules.contains("deps") && !staged && !history) {
                DependencyScanner depScanner = new DependencyScanner();
                result.addAll(depScanner.scan(context));
            }

            // Output results
            if ("sarif".equalsIgnoreCase(format)) {
                SarifReporter sarifReporter = new SarifReporter();
                if (outputFile != null) {
                    sarifReporter.writeToFile(result, outputFile.toPath());
                    System.out.println("SARIF report written to: " + outputFile.getAbsolutePath());
                } else {
                    System.out.println(sarifReporter.generate(result));
                }
            } else {
                ConsoleReporter consoleReporter = new ConsoleReporter(noColor);
                consoleReporter.report(result);
            }

            return result.exitCode(failOnWarn);

        } catch (Exception e) {
            System.err.println("Scan failed: " + e.getMessage());
            return 1;
        }
    }

    private Set<String> getEnabledModules() {
        if (modules == null || modules.isEmpty()) {
            return Set.of("secrets", "bloat", "deps");
        }
        Set<String> enabled = new HashSet<>();
        for (String m : modules) {
            enabled.add(m.trim().toLowerCase());
        }
        return enabled;
    }

    private void handleBloatFix(Path rootPath, List<Finding> bloatFindings) {
        boolean isTTY = System.console() != null;

        for (Finding f : bloatFindings) {
            String pattern = GitIgnoreFixer.suggestPattern(f.getFilePath());
            try {
                boolean added = GitIgnoreFixer.suggestAndFix(rootPath, pattern, isTTY);
                if (added) {
                    System.out.printf("  ✅ Added '%s' to .gitignore%n", pattern);
                }
            } catch (Exception e) {
                System.err.printf("  ⚠️  Could not update .gitignore: %s%n", e.getMessage());
            }
        }
    }
}
