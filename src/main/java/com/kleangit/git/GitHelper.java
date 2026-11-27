package com.kleangit.git;

import java.io.*;
import java.nio.file.Path;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Git helper for --staged and --history scanning modes.
 * Uses ProcessBuilder to invoke git commands.
 */
public class GitHelper {

    /**
     * Get the list of staged file paths via `git diff --cached --name-only`.
     * Returns absolute paths resolved against rootPath.
     */
    public static List<Path> getStagedFiles(Path rootPath) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder("git", "diff", "--cached", "--name-only");
        pb.directory(rootPath.toFile());
        pb.redirectErrorStream(true);

        Process process = pb.start();
        List<String> lines = readLines(process.getInputStream());
        int exitCode = process.waitFor();

        if (exitCode != 0) {
            throw new IOException("git diff --cached failed with exit code " + exitCode);
        }

        return lines.stream()
            .filter(l -> !l.isBlank())
            .map(l -> rootPath.resolve(l).normalize())
            .filter(p -> p.toFile().exists())
            .collect(Collectors.toList());
    }

    /**
     * Get the diff content from recent commits via `git log -p -n <count>`.
     * Returns the raw diff lines for secret scanning.
     */
    public static List<String> getHistoryDiff(Path rootPath, int commitCount) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder("git", "log", "-p", "-n", String.valueOf(commitCount));
        pb.directory(rootPath.toFile());
        pb.redirectErrorStream(true);

        Process process = pb.start();
        List<String> lines = readLines(process.getInputStream());
        int exitCode = process.waitFor();

        if (exitCode != 0) {
            throw new IOException("git log -p failed with exit code " + exitCode);
        }

        return lines;
    }

    /**
     * Check if a directory is inside a git repository.
     */
    public static boolean isGitRepo(Path path) {
        return path.resolve(".git").toFile().isDirectory();
    }

    private static List<String> readLines(InputStream is) throws IOException {
        List<String> lines = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(is))) {
            String line;
            while ((line = reader.readLine()) != null) {
                lines.add(line);
            }
        }
        return lines;
    }
}
