package com.kleangit.model;

/**
 * Represents a single scan finding.
 */
public class Finding {

    private final String ruleId;
    private final String ruleName;
    private final Severity severity;
    private final String filePath;
    private final int line;
    private final String message;
    private final String snippet;

    public Finding(String ruleId, String ruleName, Severity severity,
                   String filePath, int line, String message, String snippet) {
        this.ruleId = ruleId;
        this.ruleName = ruleName;
        this.severity = severity;
        this.filePath = filePath;
        this.line = line;
        this.message = message;
        this.snippet = snippet;
    }

    public String getRuleId() { return ruleId; }
    public String getRuleName() { return ruleName; }
    public Severity getSeverity() { return severity; }
    public String getFilePath() { return filePath; }
    public int getLine() { return line; }
    public String getMessage() { return message; }
    public String getSnippet() { return snippet; }

    @Override
    public String toString() {
        return String.format("[%s] %s — %s:%d — %s", severity, ruleName, filePath, line, message);
    }
}
