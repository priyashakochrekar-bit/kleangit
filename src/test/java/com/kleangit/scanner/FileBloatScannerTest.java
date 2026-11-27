package com.kleangit.scanner;

import com.kleangit.model.Finding;
import com.kleangit.model.Severity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.*;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for FileBloatScanner — extension blacklist, size threshold.
 */
class FileBloatScannerTest {

    private FileBloatScanner scanner;

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() {
        scanner = new FileBloatScanner();
    }

    @Test
    void testBlacklistedExtensionSql() throws IOException {
        Path file = tempDir.resolve("dump.sql");
        Files.writeString(file, "SELECT 1;");

        ScanContext ctx = new ScanContext(tempDir, null, null, false);
        List<Finding> findings = scanner.scan(ctx);

        assertTrue(findings.stream().anyMatch(
            f -> f.getRuleId().equals("BLOAT001") && f.getFilePath().contains("dump.sql")),
            "Should flag .sql file");
    }

    @Test
    void testBlacklistedExtensionZip() throws IOException {
        Path file = tempDir.resolve("archive.zip");
        Files.write(file, new byte[100]);

        ScanContext ctx = new ScanContext(tempDir, null, null, false);
        List<Finding> findings = scanner.scan(ctx);

        assertTrue(findings.stream().anyMatch(
            f -> f.getRuleId().equals("BLOAT001") && f.getFilePath().contains("archive.zip")),
            "Should flag .zip file");
    }

    @Test
    void testBlacklistedExtensionExe() throws IOException {
        Path file = tempDir.resolve("app.exe");
        Files.write(file, new byte[10]);

        ScanContext ctx = new ScanContext(tempDir, null, null, false);
        List<Finding> findings = scanner.scan(ctx);

        assertTrue(findings.stream().anyMatch(
            f -> f.getRuleId().equals("BLOAT001") && f.getFilePath().contains("app.exe")),
            "Should flag .exe file");
    }

    @Test
    void testLargeFile() throws IOException {
        Path file = tempDir.resolve("huge.txt");
        // Create a file just over 5 MB
        byte[] data = new byte[5 * 1024 * 1024 + 1];
        Files.write(file, data);

        ScanContext ctx = new ScanContext(tempDir, null, null, false);
        List<Finding> findings = scanner.scan(ctx);

        assertTrue(findings.stream().anyMatch(
            f -> f.getRuleId().equals("BLOAT002") && f.getFilePath().contains("huge.txt")),
            "Should flag file > 5 MB");
    }

    @Test
    void testNormalFile() throws IOException {
        Path file = tempDir.resolve("readme.md");
        Files.writeString(file, "# Hello World\n\nThis is a normal file.");

        ScanContext ctx = new ScanContext(tempDir, null, null, false);
        List<Finding> findings = scanner.scan(ctx);

        assertTrue(findings.isEmpty(), "Normal .md file should not be flagged");
    }

    @Test
    void testAllBlacklistedExtensions() throws IOException {
        String[] exts = {".sql", ".zip", ".exe", ".class", ".mp4", ".jar", ".log", ".bak"};
        for (String ext : exts) {
            Path file = tempDir.resolve("test" + ext);
            Files.write(file, new byte[10]);
        }

        ScanContext ctx = new ScanContext(tempDir, null, null, false);
        List<Finding> findings = scanner.scan(ctx);

        long bloatCount = findings.stream()
            .filter(f -> f.getRuleId().equals("BLOAT001"))
            .count();
        assertEquals(exts.length, bloatCount,
            "Should flag all blacklisted extensions");
    }

    @Test
    void testFormatSize() {
        assertEquals("0 B", FileBloatScanner.formatSize(0));
        assertEquals("512 B", FileBloatScanner.formatSize(512));
        assertEquals("1.0 KB", FileBloatScanner.formatSize(1024));
        assertEquals("5.0 MB", FileBloatScanner.formatSize(5L * 1024 * 1024));
        assertEquals("1.0 GB", FileBloatScanner.formatSize(1024L * 1024 * 1024));
    }
}
