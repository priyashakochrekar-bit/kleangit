package com.kleangit.scanner;

import com.kleangit.model.Finding;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.*;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for DependencyScanner — Maven XML parsing, Node.js JSON parsing,
 * scope/allowlist filtering.
 */
class DependencyScannerTest {

    private DependencyScanner scanner;

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() {
        scanner = new DependencyScanner();
    }

    // ─── Maven Tests ──────────────────────────────────────────────

    @Test
    void testMavenUnusedDependency() throws Exception {
        // pom.xml with an unused dependency
        String pomXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <project>
                <modelVersion>4.0.0</modelVersion>
                <groupId>com.example</groupId>
                <artifactId>myapp</artifactId>
                <version>1.0</version>
                <dependencies>
                    <dependency>
                        <groupId>org.apache.commons</groupId>
                        <artifactId>commons-lang3</artifactId>
                        <version>3.14.0</version>
                    </dependency>
                </dependencies>
            </project>
            """;
        Files.writeString(tempDir.resolve("pom.xml"), pomXml);

        // Java file that does NOT import commons-lang3
        Path srcDir = tempDir.resolve("src/main/java/com/example");
        Files.createDirectories(srcDir);
        Files.writeString(srcDir.resolve("App.java"), """
            package com.example;
            public class App {
                public static void main(String[] args) {}
            }
            """);

        ScanContext ctx = new ScanContext(tempDir, null, null, false);
        List<Finding> findings = scanner.scan(ctx);

        assertTrue(findings.stream().anyMatch(
            f -> f.getRuleId().equals("DEP001") && f.getMessage().contains("commons-lang3")),
            "Should detect unused Maven dependency");
    }

    @Test
    void testMavenUsedDependency() throws Exception {
        String pomXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <project>
                <modelVersion>4.0.0</modelVersion>
                <groupId>com.example</groupId>
                <artifactId>myapp</artifactId>
                <version>1.0</version>
                <dependencies>
                    <dependency>
                        <groupId>org.apache.commons</groupId>
                        <artifactId>commons-lang3</artifactId>
                        <version>3.14.0</version>
                    </dependency>
                </dependencies>
            </project>
            """;
        Files.writeString(tempDir.resolve("pom.xml"), pomXml);

        Path srcDir = tempDir.resolve("src/main/java/com/example");
        Files.createDirectories(srcDir);
        Files.writeString(srcDir.resolve("App.java"), """
            package com.example;
            import org.apache.commons.lang3.StringUtils;
            public class App {
                public static void main(String[] args) {
                    System.out.println(StringUtils.capitalize("hello"));
                }
            }
            """);

        ScanContext ctx = new ScanContext(tempDir, null, null, false);
        List<Finding> findings = scanner.scan(ctx);

        assertTrue(findings.stream().noneMatch(
            f -> f.getRuleId().equals("DEP001") && f.getMessage().contains("commons-lang3")),
            "Should NOT flag used Maven dependency");
    }

    @Test
    void testMavenRuntimeScopeSkipped() throws Exception {
        String pomXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <project>
                <modelVersion>4.0.0</modelVersion>
                <groupId>com.example</groupId>
                <artifactId>myapp</artifactId>
                <version>1.0</version>
                <dependencies>
                    <dependency>
                        <groupId>com.mysql</groupId>
                        <artifactId>mysql-connector-j</artifactId>
                        <version>8.3.0</version>
                        <scope>runtime</scope>
                    </dependency>
                </dependencies>
            </project>
            """;
        Files.writeString(tempDir.resolve("pom.xml"), pomXml);

        ScanContext ctx = new ScanContext(tempDir, null, null, false);
        List<Finding> findings = scanner.scan(ctx);

        assertTrue(findings.stream().noneMatch(f -> f.getRuleId().equals("DEP001")),
            "Should skip runtime-scoped dependencies");
    }

    @Test
    void testMavenTestScopeSkipped() throws Exception {
        String pomXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <project>
                <modelVersion>4.0.0</modelVersion>
                <groupId>com.example</groupId>
                <artifactId>myapp</artifactId>
                <version>1.0</version>
                <dependencies>
                    <dependency>
                        <groupId>org.junit.jupiter</groupId>
                        <artifactId>junit-jupiter</artifactId>
                        <version>5.10.2</version>
                        <scope>test</scope>
                    </dependency>
                </dependencies>
            </project>
            """;
        Files.writeString(tempDir.resolve("pom.xml"), pomXml);

        ScanContext ctx = new ScanContext(tempDir, null, null, false);
        List<Finding> findings = scanner.scan(ctx);

        assertTrue(findings.stream().noneMatch(f -> f.getRuleId().equals("DEP001")),
            "Should skip test-scoped dependencies");
    }

    @Test
    void testMavenAllowlistSkipped() throws Exception {
        String pomXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <project>
                <modelVersion>4.0.0</modelVersion>
                <groupId>com.example</groupId>
                <artifactId>myapp</artifactId>
                <version>1.0</version>
                <dependencies>
                    <dependency>
                        <groupId>org.projectlombok</groupId>
                        <artifactId>lombok</artifactId>
                        <version>1.18.30</version>
                    </dependency>
                </dependencies>
            </project>
            """;
        Files.writeString(tempDir.resolve("pom.xml"), pomXml);

        ScanContext ctx = new ScanContext(tempDir, null, null, false);
        List<Finding> findings = scanner.scan(ctx);

        assertTrue(findings.stream().noneMatch(
            f -> f.getRuleId().equals("DEP001") && f.getMessage().contains("lombok")),
            "Should skip allowlisted dependencies (lombok)");
    }

    // ─── Node.js Tests ────────────────────────────────────────────

    @Test
    void testNodeUnusedDependency() throws Exception {
        String packageJson = """
            {
              "name": "myapp",
              "version": "1.0.0",
              "dependencies": {
                "express": "^4.18.0",
                "lodash": "^4.17.21"
              },
              "devDependencies": {
                "jest": "^29.0.0"
              }
            }
            """;
        Files.writeString(tempDir.resolve("package.json"), packageJson);

        // JS file that only uses express
        Path srcDir = tempDir.resolve("src");
        Files.createDirectories(srcDir);
        Files.writeString(srcDir.resolve("app.js"), """
            const express = require('express');
            const app = express();
            app.listen(3000);
            """);

        ScanContext ctx = new ScanContext(tempDir, null, null, false);
        List<Finding> findings = scanner.scan(ctx);

        assertTrue(findings.stream().anyMatch(
            f -> f.getRuleId().equals("DEP002") && f.getMessage().contains("lodash")),
            "Should detect unused Node.js dependency (lodash)");

        assertTrue(findings.stream().noneMatch(
            f -> f.getRuleId().equals("DEP002") && f.getMessage().contains("express")),
            "Should NOT flag used Node.js dependency (express)");

        // devDependencies should be skipped
        assertTrue(findings.stream().noneMatch(
            f -> f.getRuleId().equals("DEP002") && f.getMessage().contains("jest")),
            "Should skip devDependencies");
    }

    @Test
    void testNodeImportSyntax() throws Exception {
        String packageJson = """
            {
              "name": "myapp",
              "version": "1.0.0",
              "dependencies": {
                "react": "^18.0.0"
              }
            }
            """;
        Files.writeString(tempDir.resolve("package.json"), packageJson);

        Path srcDir = tempDir.resolve("src");
        Files.createDirectories(srcDir);
        Files.writeString(srcDir.resolve("App.tsx"), """
            import React from 'react';
            export default function App() { return <div>Hello</div>; }
            """);

        ScanContext ctx = new ScanContext(tempDir, null, null, false);
        List<Finding> findings = scanner.scan(ctx);

        assertTrue(findings.stream().noneMatch(
            f -> f.getRuleId().equals("DEP002") && f.getMessage().contains("react")),
            "Should detect ES import syntax as usage");
    }

    @Test
    void testParsePomDependencies() throws Exception {
        String pomXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <project>
                <modelVersion>4.0.0</modelVersion>
                <groupId>com.example</groupId>
                <artifactId>myapp</artifactId>
                <version>1.0</version>
                <dependencies>
                    <dependency>
                        <groupId>com.google.guava</groupId>
                        <artifactId>guava</artifactId>
                        <version>33.0.0-jre</version>
                    </dependency>
                    <dependency>
                        <groupId>org.slf4j</groupId>
                        <artifactId>slf4j-api</artifactId>
                        <version>2.0.11</version>
                        <scope>provided</scope>
                    </dependency>
                </dependencies>
            </project>
            """;
        Path pomPath = tempDir.resolve("pom.xml");
        Files.writeString(pomPath, pomXml);

        var deps = scanner.parsePomDependencies(pomPath);
        assertEquals(2, deps.size());
        assertEquals("com.google.guava", deps.get(0).groupId());
        assertEquals("guava", deps.get(0).artifactId());
        assertNull(deps.get(0).scope());
        assertEquals("provided", deps.get(1).scope());
    }
}
