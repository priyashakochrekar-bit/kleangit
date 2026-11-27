package com.kleangit.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.kleangit.model.Finding;
import com.kleangit.model.ScanResult;
import com.kleangit.model.Severity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for SarifReporter — valid SARIF JSON structure.
 */
class SarifReporterTest {

    private SarifReporter reporter;
    private ObjectMapper mapper;

    @BeforeEach
    void setUp() {
        reporter = new SarifReporter();
        mapper = new ObjectMapper();
    }

    @Test
    void testEmptyResultsProducesValidSarif() throws Exception {
        ScanResult result = new ScanResult();
        String sarif = reporter.generate(result);

        JsonNode root = mapper.readTree(sarif);

        assertEquals("2.1.0", root.get("version").asText());
        assertNotNull(root.get("$schema"));
        assertTrue(root.has("runs"));
        assertTrue(root.get("runs").isArray());
        assertEquals(1, root.get("runs").size());

        JsonNode run = root.get("runs").get(0);
        assertEquals("KleanGit", run.at("/tool/driver/name").asText());
        assertEquals("1.0.0", run.at("/tool/driver/version").asText());
        assertTrue(run.get("results").isArray());
        assertEquals(0, run.get("results").size());
    }

    @Test
    void testFindingProducesValidResult() throws Exception {
        ScanResult result = new ScanResult();
        result.addFinding(new Finding(
            "SEC001", "AWS Access Key ID", Severity.CRITICAL,
            "src/config.java", 42,
            "Potential AWS Access Key ID detected",
            "AKIA...MPLE"
        ));

        String sarif = reporter.generate(result);
        JsonNode root = mapper.readTree(sarif);

        JsonNode results = root.get("runs").get(0).get("results");
        assertEquals(1, results.size());

        JsonNode firstResult = results.get(0);
        assertEquals("SEC001", firstResult.get("ruleId").asText());
        assertEquals("error", firstResult.get("level").asText());
        assertEquals("Potential AWS Access Key ID detected",
            firstResult.at("/message/text").asText());
        assertEquals("src/config.java",
            firstResult.at("/locations/0/physicalLocation/artifactLocation/uri").asText());
        assertEquals(42,
            firstResult.at("/locations/0/physicalLocation/region/startLine").asInt());
    }

    @Test
    void testSeverityMapping() throws Exception {
        ScanResult result = new ScanResult();
        result.addFinding(new Finding("SEC001", "Critical", Severity.CRITICAL,
            "a.java", 1, "critical", ""));
        result.addFinding(new Finding("BLOAT001", "Warning", Severity.WARNING,
            "b.sql", 0, "warning", ""));
        result.addFinding(new Finding("INFO001", "Info", Severity.INFO,
            "c.txt", 1, "info", ""));

        String sarif = reporter.generate(result);
        JsonNode root = mapper.readTree(sarif);
        JsonNode results = root.get("runs").get(0).get("results");

        assertEquals("error", results.get(0).get("level").asText());
        assertEquals("warning", results.get(1).get("level").asText());
        assertEquals("note", results.get(2).get("level").asText());
    }

    @Test
    void testRulesAreDefined() throws Exception {
        ScanResult result = new ScanResult();
        String sarif = reporter.generate(result);
        JsonNode root = mapper.readTree(sarif);

        JsonNode rules = root.at("/runs/0/tool/driver/rules");
        assertTrue(rules.isArray());
        assertTrue(rules.size() >= 15, "Should define at least 15 rules");

        // Verify rule structure
        JsonNode firstRule = rules.get(0);
        assertNotNull(firstRule.get("id"));
        assertNotNull(firstRule.get("shortDescription"));
        assertNotNull(firstRule.get("fullDescription"));
    }

    @Test
    void testMultipleFindingsInSameFile() throws Exception {
        ScanResult result = new ScanResult();
        result.addFinding(new Finding("SEC001", "AWS Key", Severity.CRITICAL,
            "config.py", 10, "AWS key found", "AKIA..."));
        result.addFinding(new Finding("SEC009", "Password", Severity.CRITICAL,
            "config.py", 20, "Password found", "pass..."));

        String sarif = reporter.generate(result);
        JsonNode root = mapper.readTree(sarif);
        JsonNode results = root.get("runs").get(0).get("results");

        assertEquals(2, results.size());
        assertEquals("config.py",
            results.get(0).at("/locations/0/physicalLocation/artifactLocation/uri").asText());
        assertEquals("config.py",
            results.get(1).at("/locations/0/physicalLocation/artifactLocation/uri").asText());
    }

    @Test
    void testSarifIsValidJson() throws Exception {
        ScanResult result = new ScanResult();
        for (int i = 0; i < 10; i++) {
            result.addFinding(new Finding(
                "SEC00" + i, "Rule " + i, Severity.CRITICAL,
                "file" + i + ".java", i + 1,
                "Finding " + i, "snippet" + i
            ));
        }

        String sarif = reporter.generate(result);
        // Should not throw
        assertDoesNotThrow(() -> mapper.readTree(sarif), "SARIF output should be valid JSON");
    }
}
