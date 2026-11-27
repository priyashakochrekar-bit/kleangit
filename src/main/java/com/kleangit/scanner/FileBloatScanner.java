package com.kleangit.scanner;

import com.kleangit.model.Finding;
import com.kleangit.model.Severity;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;

/**
 * Module B: File Bloat Scanner.
 * Flags files exceeding size threshold or matching blacklisted extensions.
 */
public class FileBloatScanner implements Scanner {

    /** Maximum file size in bytes (5 MB). */
    private static final long MAX_FILE_SIZE = 5L * 1024 * 1024;

    /** Blacklisted file extensions. */
    private static final Set<String> BLACKLISTED_EXTENSIONS = Set.of(
        ".sql", ".zip", ".exe", ".class", ".mp4", ".jar", ".log", ".bak"
    );

    /** Directories to skip. */
    private static final Set<String> SKIP_DIRS = Set.of(
        ".git", "node_modules", "target", "build"
    );

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();

        List<Path> files;
        if (context.hasFileList()) {
            files = context.getFilesToScan();
        } else {
            files = collectAllFiles(context.getRootPath());
        }

        for (Path file : files) {
            checkFile(file, context.getRootPath(), findings);
        }

        return findings;
    }

    private List<Path> collectAllFiles(Path rootPath) {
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
                    files.add(file);
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path file, IOException exc) {
                    return FileVisitResult.CONTINUE;
                }
            });
        } catch (IOException e) {
            // Skip inaccessible paths
        }
        return files;
    }

    private void checkFile(Path file, Path rootPath, List<Finding> findings) {
        try {
            String relativePath = rootPath.relativize(file).toString().replace('\\', '/');
            String fileName = file.getFileName().toString();
            long size = Files.size(file);

            // Check extension blacklist
            String ext = getExtension(fileName);
            if (BLACKLISTED_EXTENSIONS.contains(ext)) {
                findings.add(new Finding(
                    "BLOAT001", "Blacklisted File Extension", Severity.WARNING,
                    relativePath, 0,
                    String.format("File with blacklisted extension '%s' found", ext),
                    formatSize(size)
                ));
            }

            // Check file size
            if (size > MAX_FILE_SIZE) {
                findings.add(new Finding(
                    "BLOAT002", "Large File", Severity.WARNING,
                    relativePath, 0,
                    String.format("File exceeds 5 MB limit (%s)", formatSize(size)),
                    formatSize(size)
                ));
            }
        } catch (IOException e) {
            // Skip files we can't read
        }
    }

    private String getExtension(String fileName) {
        int dot = fileName.lastIndexOf('.');
        return dot >= 0 ? fileName.substring(dot).toLowerCase() : "";
    }

    /**
     * Format byte size to human-readable string.
     */
    public static String formatSize(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format("%.1f KB", bytes / 1024.0);
        if (bytes < 1024L * 1024 * 1024) return String.format("%.1f MB", bytes / (1024.0 * 1024));
        return String.format("%.1f GB", bytes / (1024.0 * 1024 * 1024));
    }
}
