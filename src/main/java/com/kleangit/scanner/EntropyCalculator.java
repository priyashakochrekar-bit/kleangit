package com.kleangit.scanner;

/**
 * Shannon entropy calculator for detecting high-randomness strings
 * that may be secrets.
 */
public class EntropyCalculator {

    private EntropyCalculator() {}

    /**
     * Calculate Shannon entropy of a string.
     * Returns bits per character.
     */
    public static double calculate(String s) {
        if (s == null || s.isEmpty()) return 0.0;

        int[] freq = new int[256];
        for (char c : s.toCharArray()) {
            if (c < 256) freq[c]++;
        }

        double entropy = 0.0;
        double len = s.length();
        for (int f : freq) {
            if (f > 0) {
                double p = f / len;
                entropy -= p * (Math.log(p) / Math.log(2));
            }
        }
        return entropy;
    }

    /**
     * Check if a token is a standard UUID (8-4-4-4-12 hex format).
     */
    public static boolean isUUID(String token) {
        return token.matches("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    }

    /**
     * Check if a token is a hex hash (SHA-256: 64 chars, SHA-1: 40 chars, MD5: 32 chars).
     */
    public static boolean isHexHash(String token) {
        return token.matches("[0-9a-fA-F]{32}") ||
               token.matches("[0-9a-fA-F]{40}") ||
               token.matches("[0-9a-fA-F]{64}");
    }

    /**
     * Check if a token looks like a URL.
     */
    public static boolean isURL(String token) {
        return token.startsWith("http://") || token.startsWith("https://");
    }

    /**
     * Check if a string is in an assignment context (contains = or : suggesting key-value).
     */
    public static boolean isAssignmentContext(String line) {
        // Look for assignment operators suggesting key=value or key: value
        return line.contains("=") || line.contains(":");
    }

    /**
     * Check if the file is a dotenv-style file.
     */
    public static boolean isDotEnvFile(String fileName) {
        return fileName != null && (fileName.equals(".env") || fileName.endsWith(".env") ||
               fileName.endsWith(".env.local") || fileName.endsWith(".env.production"));
    }
}
