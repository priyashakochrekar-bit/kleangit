package com.kleangit.report;

import com.kleangit.model.Finding;
import com.kleangit.model.ScanResult;
import com.kleangit.model.Severity;

import java.util.List;

/**
 * Console reporter with ANSI colour output.
 */
public class ConsoleReporter {

    // ANSI escape codes
    private static final String RED = "\033[31m";
    private static final String YELLOW = "\033[33m";
    private static final String GREEN = "\033[32m";
    private static final String BOLD = "\033[1m";
    private static final String RESET = "\033[0m";

    private final boolean noColor;

    public ConsoleReporter(boolean noColor) {
        this.noColor = noColor;
    }

    /**
     * Print the scan result to stdout.
     */
    public void report(ScanResult result) {
        List<Finding> findings = result.getFindings();

        printHeader();

        if (findings.isEmpty()) {
            printLine(GREEN, "✅ CLEAN", "No issues found. Repository looks good!");
            printFooter(result);
            return;
        }

        // Group by severity
        List<Finding> criticals = findings.stream()
            .filter(f -> f.getSeverity() == Severity.CRITICAL).toList();
        List<Finding> warnings = findings.stream()
            .filter(f -> f.getSeverity() == Severity.WARNING).toList();
        List<Finding> infos = findings.stream()
            .filter(f -> f.getSeverity() == Severity.INFO).toList();

        // Print critical findings first
        if (!criticals.isEmpty()) {
            System.out.println();
            System.out.println(colorize(RED, "── Secrets & Critical Issues (" + criticals.size() + ") ──"));
            for (Finding f : criticals) {
                printFinding(f, RED, "🔴");
            }
        }

        // Print warnings
        if (!warnings.isEmpty()) {
            System.out.println();
            System.out.println(colorize(YELLOW, "── Warnings (" + warnings.size() + ") ──"));
            for (Finding f : warnings) {
                printFinding(f, YELLOW, "🟡");
            }
        }

        // Print info
        if (!infos.isEmpty()) {
            System.out.println();
            System.out.println(colorize(GREEN, "── Info (" + infos.size() + ") ──"));
            for (Finding f : infos) {
                printFinding(f, GREEN, "🟢");
            }
        }

        printFooter(result);
    }

    private void printHeader() {
        System.out.println();
        System.out.println(bold("╔══════════════════════════════════════╗"));
        System.out.println(bold("║          KleanGit Scan Report        ║"));
        System.out.println(bold("╚══════════════════════════════════════╝"));
    }

    private void printFinding(Finding f, String color, String icon) {
        String location = f.getLine() > 0 ?
            f.getFilePath() + ":" + f.getLine() :
            f.getFilePath();

        System.out.printf("  %s %s [%s]  %s%n",
            icon,
            colorize(color, f.getSeverity().name()),
            f.getRuleName(),
            location);

        System.out.printf("     → %s%n", f.getMessage());

        if (f.getSnippet() != null && !f.getSnippet().isEmpty()) {
            System.out.printf("     snippet: %s%n", f.getSnippet());
        }
    }

    private void printFooter(ScanResult result) {
        System.out.println();
        System.out.println(bold("── Summary ──"));
        System.out.printf("  Critical: %s  |  Warnings: %s  |  Info: %s  |  Total: %d%n",
            colorize(RED, String.valueOf(result.countBySeverity(Severity.CRITICAL))),
            colorize(YELLOW, String.valueOf(result.countBySeverity(Severity.WARNING))),
            colorize(GREEN, String.valueOf(result.countBySeverity(Severity.INFO))),
            result.getFindings().size());
        System.out.println();
    }

    private void printLine(String color, String prefix, String message) {
        System.out.printf("  %s %s%n", colorize(color, prefix), message);
    }

    private String colorize(String color, String text) {
        if (noColor) return text;
        return color + text + RESET;
    }

    private String bold(String text) {
        if (noColor) return text;
        return BOLD + text + RESET;
    }
}
