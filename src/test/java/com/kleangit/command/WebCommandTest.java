package com.kleangit.command;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for WebCommand JSON scan API logic.
 */
class WebCommandTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void testExecuteScanJsonDetectsSecret() throws Exception {
        String payload = """
            {
              "files": [
                {
                  "path": "src/config.env",
                  "content": "AWS_ACCESS_KEY_ID=AKIAI44QH8DHBG5BR29Q"
                }
              ],
              "modules": ["secrets", "bloat", "deps"]
            }
            """;

        String responseJson = WebCommand.executeScanJson(payload);
        JsonNode root = MAPPER.readTree(responseJson);

        assertEquals(1, root.get("exitCode").asInt());
        assertEquals(1, root.get("criticalCount").asInt());
        assertTrue(root.get("findings").size() >= 1);
        assertTrue(root.get("sarif").asText().contains("\"version\" : \"2.1.0\""));
    }

    @Test
    void testExecuteScanJsonCleanFile() throws Exception {
        String payload = """
            {
              "files": [
                {
                  "path": "src/App.java",
                  "content": "public class App {}"
                }
              ],
              "modules": ["secrets", "bloat", "deps"]
            }
            """;

        String responseJson = WebCommand.executeScanJson(payload);
        JsonNode root = MAPPER.readTree(responseJson);

        assertEquals(0, root.get("exitCode").asInt());
        assertEquals(0, root.get("findings").size());
    }

    @Test
    void testExecuteScanJsonRejectsPathTraversal() {
        String payload = """
            {
              "files": [
                {
                  "path": "../../evil.txt",
                  "content": "hello"
                }
              ]
            }
            """;

        assertThrows(IllegalArgumentException.class, () -> WebCommand.executeScanJson(payload));
    }
}
