package com.kleangit.command;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.kleangit.model.Finding;
import com.kleangit.model.ScanResult;
import com.kleangit.model.Severity;
import com.kleangit.report.SarifReporter;
import com.kleangit.scanner.*;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;

/**
 * The `kleangit web` subcommand — launches an interactive browser playground
 * for live demos and hackathons using Java's built-in HttpServer.
 */
@Command(
    name = "web",
    description = "Start the interactive KleanGit web playground.",
    mixinStandardHelpOptions = true
)
public class WebCommand implements Callable<Integer> {

    @Option(names = {"-p", "--port"}, description = "Port to listen on (defaults to PORT env var or 8080).")
    private Integer port;

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Override
    public Integer call() {
        int listenPort = resolvePort();
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(listenPort), 0);
            server.createContext("/", WebCommand::handleIndex);
            server.createContext("/health", WebCommand::handleHealth);
            server.createContext("/api/scan", WebCommand::handleScan);
            server.setExecutor(Executors.newFixedThreadPool(4));
            server.start();

            System.out.println("KleanGit Web Playground running at http://localhost:" + listenPort);
            System.out.println("Press Ctrl+C to stop.");
            Thread.currentThread().join();
            return 0;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return 0;
        } catch (Exception e) {
            System.err.println("Failed to start web server: " + e.getMessage());
            return 1;
        }
    }

    private int resolvePort() {
        if (port != null) return port;
        String envPort = System.getenv("PORT");
        if (envPort != null && !envPort.isBlank()) {
            try {
                return Integer.parseInt(envPort.trim());
            } catch (NumberFormatException ignored) {
            }
        }
        return 8080;
    }

    private static void handleIndex(HttpExchange exchange) throws IOException {
        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendResponse(exchange, 405, "text/plain", "Method Not Allowed");
            return;
        }
        try (InputStream is = WebCommand.class.getResourceAsStream("/web/index.html")) {
            if (is == null) {
                sendResponse(exchange, 500, "text/plain", "Web UI resource not found");
                return;
            }
            byte[] html = is.readAllBytes();
            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
            exchange.sendResponseHeaders(200, html.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(html);
            }
        }
    }

    private static void handleHealth(HttpExchange exchange) throws IOException {
        sendResponse(exchange, 200, "application/json", "{\"status\":\"ok\"}");
    }

    private static void handleScan(HttpExchange exchange) throws IOException {
        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendResponse(exchange, 405, "application/json", "{\"error\":\"Method Not Allowed\"}");
            return;
        }
        try {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String responseJson = executeScanJson(body);
            sendResponse(exchange, 200, "application/json", responseJson);
        } catch (Exception e) {
            String err = MAPPER.writeValueAsString(Map.of("error", e.getMessage() != null ? e.getMessage() : "Scan failed"));
            sendResponse(exchange, 400, "application/json", err);
        }
    }

    /**
     * Execute a scan from a JSON payload in an isolated temp directory.
     * Package-private for unit testing.
     */
    static String executeScanJson(String requestBody) throws IOException {
        JsonNode root = MAPPER.readTree(requestBody);
        JsonNode filesNode = root.get("files");
        if (filesNode == null || !filesNode.isArray() || filesNode.isEmpty()) {
            throw new IllegalArgumentException("Request must include non-empty 'files' array.");
        }

        Set<String> modules = new HashSet<>();
        JsonNode modulesNode = root.get("modules");
        if (modulesNode != null && modulesNode.isArray()) {
            for (JsonNode m : modulesNode) {
                modules.add(m.asText().trim().toLowerCase());
            }
        } else {
            modules.addAll(Set.of("secrets", "bloat", "deps"));
        }

        Path tempDir = Files.createTempDirectory("kleangit-web-");
        try {
            for (JsonNode fileNode : filesNode) {
                String rawPath = fileNode.path("path").asText("sample.txt").replace("\\", "/");
                while (rawPath.startsWith("/")) {
                    rawPath = rawPath.substring(1);
                }
                Path resolved = tempDir.resolve(rawPath).normalize();
                if (!resolved.startsWith(tempDir)) {
                    throw new IllegalArgumentException("Invalid file path: " + rawPath);
                }
                if (resolved.getParent() != null) {
                    Files.createDirectories(resolved.getParent());
                }
                Files.writeString(resolved, fileNode.path("content").asText(""));
            }

            ScanContext context = new ScanContext(tempDir, null, null, false);
            ScanResult result = new ScanResult();

            if (modules.contains("secrets")) {
                result.addAll(new SecretScanner().scan(context));
            }
            if (modules.contains("bloat")) {
                result.addAll(new FileBloatScanner().scan(context));
            }
            if (modules.contains("deps")) {
                result.addAll(new DependencyScanner().scan(context));
            }

            ObjectNode response = MAPPER.createObjectNode();
            response.put("exitCode", result.exitCode(false));
            response.put("criticalCount", result.countBySeverity(Severity.CRITICAL));
            response.put("warningCount", result.countBySeverity(Severity.WARNING));
            response.put("sarif", new SarifReporter().generate(result));

            ArrayNode findingsArr = response.putArray("findings");
            for (Finding f : result.getFindings()) {
                ObjectNode fn = findingsArr.addObject();
                fn.put("ruleId", f.getRuleId());
                fn.put("ruleName", f.getRuleName());
                fn.put("severity", f.getSeverity().name());
                fn.put("filePath", f.getFilePath());
                fn.put("line", f.getLine());
                fn.put("message", f.getMessage());
                fn.put("snippet", f.getSnippet() != null ? f.getSnippet() : "");
            }
            return MAPPER.writeValueAsString(response);
        } finally {
            deleteRecursively(tempDir);
        }
    }

    private static void deleteRecursively(Path dir) {
        try (var walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
            });
        } catch (IOException ignored) {
        }
    }

    private static void sendResponse(HttpExchange exchange, int status, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType + "; charset=UTF-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}
