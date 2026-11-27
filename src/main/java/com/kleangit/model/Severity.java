package com.kleangit.model;

/**
 * Severity levels for scan findings.
 */
public enum Severity {
    CRITICAL,  // Secrets, credentials — exit code 1
    WARNING,   // Bloat, unused deps — exit code 2
    INFO       // Informational — no exit code impact
}
