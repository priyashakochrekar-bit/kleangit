package com.kleangit.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.kleangit.model.Finding;
import com.kleangit.model.ScanResult;
import com.kleangit.model.Severity;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * SARIF v2.1.0 reporter for GitHub Code Scanning integration.
 */
public class SarifReporter {

    private static final String SARIF_VERSION = "2.1.0";
    private static final String SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";
    private static final String TOOL_NAME = "KleanGit";
    private static final String TOOL_VERSION = "1.0.0";

    private final ObjectMapper mapper;

    public SarifReporter() {
        this.mapper = new ObjectMapper();
        mapper.enable(SerializationFeature.INDENT_OUTPUT);
    }

    /**
     * Generate SARIF JSON string from scan results.
     */
    public String generate(ScanResult result) {
        try {
            ObjectNode root = buildSarifDocument(result);
            return mapper.writeValueAsString(root);
        } catch (Exception e) {
            throw new RuntimeException("Failed to generate SARIF output", e);
        }
    }

    /**
     * Write SARIF output to a file.
     */
    public void writeToFile(ScanResult result, Path outputPath) throws IOException {
        String sarif = generate(result);
        Files.writeString(outputPath, sarif);
    }

    /**
     * Build the complete SARIF document.
     */
    ObjectNode buildSarifDocument(ScanResult result) {
        ObjectNode root = mapper.createObjectNode();
        root.put("version", SARIF_VERSION);
        root.put("$schema", SARIF_SCHEMA);

        ArrayNode runs = root.putArray("runs");
        ObjectNode run = runs.addObject();

        // Tool
        ObjectNode tool = run.putObject("tool");
        ObjectNode driver = tool.putObject("driver");
        driver.put("name", TOOL_NAME);
        driver.put("version", TOOL_VERSION);
        driver.put("informationUri", "https://github.com/kleangit/kleangit");

        // Rules
        ArrayNode rules = driver.putArray("rules");
        addRules(rules);

        // Results
        ArrayNode results = run.putArray("results");
        for (Finding finding : result.getFindings()) {
            addResult(results, finding);
        }

        return root;
    }

    private void addRules(ArrayNode rules) {
        addRule(rules, "SEC001", "AWS Access Key ID", "Detects AWS Access Key IDs (AKIA...)");
        addRule(rules, "SEC002", "AWS Secret Access Key", "Detects AWS Secret Access Keys");
        addRule(rules, "SEC003", "Stripe Secret Key", "Detects Stripe live/test secret keys");
        addRule(rules, "SEC004", "GitHub Personal Access Token", "Detects GitHub PATs (ghp_/github_pat_)");
        addRule(rules, "SEC005", "Slack Bot/User Token", "Detects Slack bot or user tokens");
        addRule(rules, "SEC006", "JSON Web Token", "Detects JWT tokens");
        addRule(rules, "SEC007", "Google API Key", "Detects Google API keys (AIza...)");
        addRule(rules, "SEC008", "PEM Private Key", "Detects PEM private key headers");
        addRule(rules, "SEC009", "Hardcoded Password", "Detects hardcoded password assignments");
        addRule(rules, "SEC010", "Generic API Key/Secret Assignment", "Detects generic API key or secret assignments");
        addRule(rules, "SEC011", "Database Connection String", "Detects database connection strings with credentials");
        addRule(rules, "SEC012", "Twilio API Key", "Detects Twilio API keys");
        addRule(rules, "SEC013", "SendGrid API Key", "Detects SendGrid API keys");
        addRule(rules, "SEC-ENTROPY", "High-Entropy String", "Detects high-entropy strings in assignment context");
        addRule(rules, "BLOAT001", "Blacklisted File Extension", "Files with blacklisted extensions");
        addRule(rules, "BLOAT002", "Large File", "Files exceeding 5 MB size limit");
        addRule(rules, "DEP001", "Unused Maven Dependency", "Potentially unused Maven dependency");
        addRule(rules, "DEP002", "Unused Node.js Dependency", "Potentially unused Node.js dependency");
    }

    private void addRule(ArrayNode rules, String id, String name, String description) {
        ObjectNode rule = rules.addObject();
        rule.put("id", id);
        ObjectNode shortDesc = rule.putObject("shortDescription");
        shortDesc.put("text", name);
        ObjectNode fullDesc = rule.putObject("fullDescription");
        fullDesc.put("text", description);
    }

    private void addResult(ArrayNode results, Finding finding) {
        ObjectNode result = results.addObject();
        result.put("ruleId", finding.getRuleId());
        result.put("level", sarifLevel(finding.getSeverity()));

        ObjectNode message = result.putObject("message");
        message.put("text", finding.getMessage());

        // Location
        ArrayNode locations = result.putArray("locations");
        ObjectNode location = locations.addObject();
        ObjectNode physicalLocation = location.putObject("physicalLocation");
        ObjectNode artifactLocation = physicalLocation.putObject("artifactLocation");
        artifactLocation.put("uri", finding.getFilePath());

        if (finding.getLine() > 0) {
            ObjectNode region = physicalLocation.putObject("region");
            region.put("startLine", finding.getLine());
        }
    }

    /**
     * Map severity to SARIF level.
     */
    private String sarifLevel(Severity severity) {
        return switch (severity) {
            case CRITICAL -> "error";
            case WARNING -> "warning";
            case INFO -> "note";
        };
    }
}
