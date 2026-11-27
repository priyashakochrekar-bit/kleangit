package com.kleangit.scanner;

import com.kleangit.model.Finding;

import java.nio.file.Path;
import java.util.List;

/**
 * Common interface for all scanning modules.
 */
public interface Scanner {

    /**
     * Run the scan on the given context and return findings.
     */
    List<Finding> scan(ScanContext context);
}
