package com.kleangit.scanner;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.kleangit.model.Finding;
import com.kleangit.model.Severity;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.w3c.dom.*;

/**
 * Module C: Smart Unused Dependency Scanner.
 * Supports Maven (pom.xml) and Node.js (package.json).
 */
public class DependencyScanner implements Scanner {

    /** Built-in allowlist of artifacts that are never directly imported. */
    private static final Set<String> MAVEN_ALLOWLIST = Set.of(
        "lombok", "mysql-connector-java", "mysql-connector-j", "postgresql",
        "slf4j-simple", "slf4j-api", "logback-classic", "logback-core",
        "junit-jupiter", "junit-jupiter-api", "junit-jupiter-engine",
        "junit-platform-launcher", "h2", "hsqldb",
        "jackson-databind", "jackson-core", "jackson-annotations",
        "hibernate-core", "hibernate-entitymanager",
        "picocli", "picocli-codegen"
    );

    /** Maven scopes to skip. */
    private static final Set<String> SKIP_SCOPES = Set.of("runtime", "test", "provided");

    /** Pattern for spring-boot-starter-* artifacts. */
    private static final Pattern SPRING_STARTER = Pattern.compile("spring-boot-starter-.*");

    /** Patterns for Node.js imports. */
    private static final Pattern NODE_REQUIRE = Pattern.compile("require\\(['\"]([^'\"]+)['\"]\\)");
    private static final Pattern NODE_IMPORT = Pattern.compile("(?:import\\s+.*?from\\s+['\"]([^'\"]+)['\"]|import\\s+['\"]([^'\"]+)['\"])");

    private static final Set<String> SKIP_DIRS = Set.of(
        ".git", "node_modules", "target", "build", ".idea", ".gradle"
    );

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        Path root = context.getRootPath();

        // Check for Maven project
        Path pomPath = root.resolve("pom.xml");
        if (Files.exists(pomPath)) {
            findings.addAll(scanMaven(root, pomPath));
        }

        // Check for Node.js project
        Path packageJsonPath = root.resolve("package.json");
        if (Files.exists(packageJsonPath)) {
            findings.addAll(scanNodeJs(root, packageJsonPath));
        }

        return findings;
    }

    // ─── Maven ────────────────────────────────────────────────────

    private List<Finding> scanMaven(Path root, Path pomPath) {
        List<Finding> findings = new ArrayList<>();
        try {
            List<MavenDep> deps = parsePomDependencies(pomPath);
            Set<String> imports = collectJavaImports(root);

            for (MavenDep dep : deps) {
                // Skip test/runtime/provided scopes
                if (dep.scope != null && SKIP_SCOPES.contains(dep.scope.toLowerCase())) continue;

                // Skip allowlisted artifacts
                if (MAVEN_ALLOWLIST.contains(dep.artifactId)) continue;
                if (SPRING_STARTER.matcher(dep.artifactId).matches()) continue;

                // Check if any import matches the dependency's expected package
                String expectedPrefix = dep.groupId;
                boolean used = imports.stream().anyMatch(imp -> imp.startsWith(expectedPrefix));

                if (!used) {
                    findings.add(new Finding(
                        "DEP001", "Potentially Unused Maven Dependency", Severity.WARNING,
                        "pom.xml", 0,
                        String.format("Dependency '%s:%s' may be unused — no matching imports found",
                            dep.groupId, dep.artifactId),
                        dep.groupId + ":" + dep.artifactId
                    ));
                }
            }
        } catch (Exception e) {
            // If we can't parse, skip gracefully
        }
        return findings;
    }

    /**
     * Parse dependencies from pom.xml using DOM.
     */
    List<MavenDep> parsePomDependencies(Path pomPath) throws Exception {
        List<MavenDep> deps = new ArrayList<>();
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        // Disable external entities for security
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        DocumentBuilder builder = factory.newDocumentBuilder();
        Document doc = builder.parse(pomPath.toFile());
        doc.getDocumentElement().normalize();

        NodeList depNodes = doc.getElementsByTagName("dependency");
        for (int i = 0; i < depNodes.getLength(); i++) {
            Element depElement = (Element) depNodes.item(i);
            String groupId = getElementText(depElement, "groupId");
            String artifactId = getElementText(depElement, "artifactId");
            String scope = getElementText(depElement, "scope");

            if (groupId != null && artifactId != null) {
                deps.add(new MavenDep(groupId, artifactId, scope));
            }
        }
        return deps;
    }

    private String getElementText(Element parent, String tagName) {
        NodeList nodes = parent.getElementsByTagName(tagName);
        if (nodes.getLength() > 0) {
            return nodes.item(0).getTextContent().trim();
        }
        return null;
    }

    /**
     * Walk source files and collect all Java import statements.
     */
    Set<String> collectJavaImports(Path root) {
        Set<String> imports = new HashSet<>();
        try {
            Files.walkFileTree(root, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                    String name = dir.getFileName().toString();
                    if (SKIP_DIRS.contains(name)) return FileVisitResult.SKIP_SUBTREE;
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    if (file.toString().endsWith(".java")) {
                        try {
                            List<String> lines = Files.readAllLines(file);
                            for (String line : lines) {
                                String trimmed = line.trim();
                                if (trimmed.startsWith("import ")) {
                                    String imp = trimmed
                                        .replaceFirst("^import\\s+static\\s+", "")
                                        .replaceFirst("^import\\s+", "")
                                        .replace(";", "")
                                        .trim();
                                    imports.add(imp);
                                }
                            }
                        } catch (IOException e) {
                            // Skip unreadable files
                        }
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path file, IOException exc) {
                    return FileVisitResult.CONTINUE;
                }
            });
        } catch (IOException e) {
            // Skip inaccessible paths
        }
        return imports;
    }

    // ─── Node.js ──────────────────────────────────────────────────

    private List<Finding> scanNodeJs(Path root, Path packageJsonPath) {
        List<Finding> findings = new ArrayList<>();
        try {
            ObjectMapper mapper = new ObjectMapper();
            JsonNode rootNode = mapper.readTree(packageJsonPath.toFile());

            JsonNode depsNode = rootNode.get("dependencies");
            if (depsNode == null || !depsNode.isObject()) return findings;

            Set<String> declaredDeps = new HashSet<>();
            depsNode.fieldNames().forEachRemaining(declaredDeps::add);

            Set<String> usedPackages = collectNodeImports(root);

            for (String dep : declaredDeps) {
                // Check if any import references this package
                boolean used = usedPackages.stream().anyMatch(imp ->
                    imp.equals(dep) || imp.startsWith(dep + "/"));

                if (!used) {
                    findings.add(new Finding(
                        "DEP002", "Potentially Unused Node.js Dependency", Severity.WARNING,
                        "package.json", 0,
                        String.format("Dependency '%s' may be unused — no matching imports found", dep),
                        dep
                    ));
                }
            }
        } catch (Exception e) {
            // Skip gracefully
        }
        return findings;
    }

    /**
     * Walk project for JS/TS files and collect imported package names.
     */
    Set<String> collectNodeImports(Path root) {
        Set<String> packages = new HashSet<>();
        Set<String> jsExtensions = Set.of(".js", ".jsx", ".ts", ".tsx");

        try {
            Files.walkFileTree(root, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                    String name = dir.getFileName().toString();
                    if (SKIP_DIRS.contains(name)) return FileVisitResult.SKIP_SUBTREE;
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    String fileName = file.getFileName().toString();
                    String ext = fileName.contains(".") ?
                        fileName.substring(fileName.lastIndexOf('.')) : "";
                    if (jsExtensions.contains(ext)) {
                        try {
                            String content = Files.readString(file);

                            // Match require('pkg')
                            Matcher reqMatcher = NODE_REQUIRE.matcher(content);
                            while (reqMatcher.find()) {
                                packages.add(normalizePackageName(reqMatcher.group(1)));
                            }

                            // Match import ... from 'pkg'
                            Matcher impMatcher = NODE_IMPORT.matcher(content);
                            while (impMatcher.find()) {
                                String pkg = impMatcher.group(1) != null ?
                                    impMatcher.group(1) : impMatcher.group(2);
                                if (pkg != null) {
                                    packages.add(normalizePackageName(pkg));
                                }
                            }
                        } catch (IOException e) {
                            // Skip unreadable files
                        }
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path file, IOException exc) {
                    return FileVisitResult.CONTINUE;
                }
            });
        } catch (IOException e) {
            // Skip inaccessible paths
        }
        return packages;
    }

    /**
     * Normalize a package name: for relative paths, return as-is.
     * For scoped packages (@scope/name), return the full scoped name.
     * For regular packages, return just the package name.
     */
    private String normalizePackageName(String raw) {
        if (raw.startsWith(".") || raw.startsWith("/")) return raw;
        if (raw.startsWith("@")) {
            // Scoped package: @scope/name or @scope/name/subpath
            String[] parts = raw.split("/", 3);
            return parts.length >= 2 ? parts[0] + "/" + parts[1] : raw;
        }
        // Regular: name or name/subpath
        return raw.split("/", 2)[0];
    }

    /** Internal record for a parsed Maven dependency. */
    record MavenDep(String groupId, String artifactId, String scope) {}
}
