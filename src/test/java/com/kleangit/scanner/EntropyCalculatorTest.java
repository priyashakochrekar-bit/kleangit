package com.kleangit.scanner;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for EntropyCalculator — Shannon entropy, UUID/hash/URL exclusion.
 */
class EntropyCalculatorTest {

    @Test
    void testLowEntropyString() {
        // "aaaaaaaaaa" has entropy 0
        double entropy = EntropyCalculator.calculate("aaaaaaaaaa");
        assertEquals(0.0, entropy, 0.001);
    }

    @Test
    void testHighEntropyString() {
        // A random-looking string should have high entropy
        double entropy = EntropyCalculator.calculate("aB3dEfGh1jK2MnOp4rStUv");
        assertTrue(entropy > 4.0, "Random-looking string should have high entropy");
    }

    @Test
    void testEmptyString() {
        assertEquals(0.0, EntropyCalculator.calculate(""), 0.001);
    }

    @Test
    void testNullString() {
        assertEquals(0.0, EntropyCalculator.calculate(null), 0.001);
    }

    @Test
    void testUUIDDetection() {
        assertTrue(EntropyCalculator.isUUID("550e8400-e29b-41d4-a716-446655440000"));
        assertFalse(EntropyCalculator.isUUID("not-a-uuid-at-all"));
        assertFalse(EntropyCalculator.isUUID("AKIAIOSFODNN7EXAMPLE1"));
    }

    @Test
    void testHexHashDetection() {
        // MD5 (32 hex chars)
        assertTrue(EntropyCalculator.isHexHash("d41d8cd98f00b204e9800998ecf8427e"));
        // SHA-1 (40 hex chars)
        assertTrue(EntropyCalculator.isHexHash("da39a3ee5e6b4b0d3255bfef95601890afd80709"));
        // SHA-256 (64 hex chars)
        assertTrue(EntropyCalculator.isHexHash(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        // Not a hash
        assertFalse(EntropyCalculator.isHexHash("notahash"));
    }

    @Test
    void testURLDetection() {
        assertTrue(EntropyCalculator.isURL("https://example.com/path"));
        assertTrue(EntropyCalculator.isURL("http://localhost:8080"));
        assertFalse(EntropyCalculator.isURL("ftp://files.example.com"));
        assertFalse(EntropyCalculator.isURL("AKIAIOSFODNN7EXAMPLE1"));
    }

    @Test
    void testAssignmentContext() {
        assertTrue(EntropyCalculator.isAssignmentContext("API_KEY=sk_live_abc123"));
        assertTrue(EntropyCalculator.isAssignmentContext("\"key\": \"value\""));
        assertFalse(EntropyCalculator.isAssignmentContext("just some plain text"));
    }

    @Test
    void testDotEnvFile() {
        assertTrue(EntropyCalculator.isDotEnvFile(".env"));
        assertTrue(EntropyCalculator.isDotEnvFile(".env.local"));
        assertTrue(EntropyCalculator.isDotEnvFile(".env.production"));
        assertFalse(EntropyCalculator.isDotEnvFile("config.yml"));
        assertFalse(EntropyCalculator.isDotEnvFile(null));
    }

    @Test
    void testEntropyOfBinaryLikeString() {
        // All distinct characters => higher entropy
        String allDistinct = "abcdefghijklmnopqrstuv";
        double entropy = EntropyCalculator.calculate(allDistinct);
        assertTrue(entropy > 4.0, "String with all distinct chars should have high entropy");
    }
}
