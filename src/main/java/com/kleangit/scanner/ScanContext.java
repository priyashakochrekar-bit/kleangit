package com.kleangit.scanner;

import java.nio.file.Path;
import java.util.List;

/**
 * Context object passed to scanners with all necessary scan configuration.
 */
public class ScanContext {

    private final Path rootPath;
    private final List<Path> filesToScan;      // null = walk entire rootPath
    private final List<String> diffContent;     // non-null only for --history mode
    private final boolean fix;

    public ScanContext(Path rootPath, List<Path> filesToScan, List<String> diffContent, boolean fix) {
        this.rootPath = rootPath;
        this.filesToScan = filesToScan;
        this.diffContent = diffContent;
        this.fix = fix;
    }

    public Path getRootPath() { return rootPath; }
    public List<Path> getFilesToScan() { return filesToScan; }
    public List<String> getDiffContent() { return diffContent; }
    public boolean isFix() { return fix; }

    public boolean hasFileList() {
        return filesToScan != null && !filesToScan.isEmpty();
    }

    public boolean hasDiffContent() {
        return diffContent != null && !diffContent.isEmpty();
    }
}
