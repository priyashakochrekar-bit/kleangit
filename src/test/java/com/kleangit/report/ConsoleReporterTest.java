package com.kleangit.report;

import com.kleangit.model.Finding;
import com.kleangit.model.ScanResult;
import com.kleangit.model.Severity;
import org.junit.jupiter.api.Test;

import java.io.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for ConsoleReporter — ANSI output and --no-color mode.
 */
class ConsoleReporterTest {

    @Test
    void testNoColorMode() {
        ConsoleReporter reporter = new ConsoleReporter(true);
        ScanResult result = new ScanResult();
        result.addFinding(new Finding("SEC001", "AWS Key", Severity.CRITICAL,
            "config.py", 10, "AWS key found", "AKIA..."));

        // Capture stdout
        PrintStream originalOut = System.out;
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        System.setOut(new PrintStream(baos));

        reporter.report(result);

        System.setOut(originalOut);
        String output = baos.toString();

        // Should NOT contain ANSI escape codes
        assertFalse(output.contains("\033["), "No-color mode should not contain ANSI codes");
        assertTrue(output.contains("AWS Key"), "Should contain rule name");
        assertTrue(output.contains("config.py"), "Should contain file path");
    }

    @Test
    void testColorMode() {
        ConsoleReporter reporter = new ConsoleReporter(false);
        ScanResult result = new ScanResult();
        result.addFinding(new Finding("SEC001", "AWS Key", Severity.CRITICAL,
            "config.py", 10, "AWS key found", "AKIA..."));

        PrintStream originalOut = System.out;
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        System.setOut(new PrintStream(baos));

        reporter.report(result);

        System.setOut(originalOut);
        String output = baos.toString();

        // Should contain ANSI escape codes
        assertTrue(output.contains("\033["), "Color mode should contain ANSI codes");
    }

    @Test
    void testCleanReport() {
        ConsoleReporter reporter = new ConsoleReporter(true);
        ScanResult result = new ScanResult();

        PrintStream originalOut = System.out;
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        System.setOut(new PrintStream(baos));

        reporter.report(result);

        System.setOut(originalOut);
        String output = baos.toString();

        assertTrue(output.contains("CLEAN"), "Should show CLEAN for empty results");
    }

    @Test
    void testSummarySection() {
        ConsoleReporter reporter = new ConsoleReporter(true);
        ScanResult result = new ScanResult();
        result.addFinding(new Finding("SEC001", "AWS Key", Severity.CRITICAL,
            "a.py", 1, "secret", ""));
        result.addFinding(new Finding("BLOAT001", "Big File", Severity.WARNING,
            "b.zip", 0, "bloat", ""));

        PrintStream originalOut = System.out;
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        System.setOut(new PrintStream(baos));

        reporter.report(result);

        System.setOut(originalOut);
        String output = baos.toString();

        assertTrue(output.contains("Summary"), "Should contain Summary section");
        assertTrue(output.contains("Total: 2"), "Should show total count");
    }
}
