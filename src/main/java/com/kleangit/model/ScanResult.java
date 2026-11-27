package com.kleangit.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Aggregated scan results with summary statistics.
 */
public class ScanResult {

    private final List<Finding> findings = new ArrayList<>();

    public void addFinding(Finding finding) {
        findings.add(finding);
    }

    public void addAll(List<Finding> more) {
        findings.addAll(more);
    }

    public List<Finding> getFindings() {
        return Collections.unmodifiableList(findings);
    }

    public long countBySeverity(Severity severity) {
        return findings.stream().filter(f -> f.getSeverity() == severity).count();
    }

    public boolean hasCritical() {
        return countBySeverity(Severity.CRITICAL) > 0;
    }

    public boolean hasWarning() {
        return countBySeverity(Severity.WARNING) > 0;
    }

    public boolean isEmpty() {
        return findings.isEmpty();
    }

    /**
     * Returns the appropriate CLI exit code.
     * @param failOnWarn if true, warnings also cause exit code 1
     */
    public int exitCode(boolean failOnWarn) {
        if (hasCritical()) return 1;
        if (hasWarning()) return failOnWarn ? 1 : 2;
        return 0;
    }
}
