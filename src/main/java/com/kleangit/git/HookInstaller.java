package com.kleangit.git;

import java.io.IOException;
import java.nio.file.*;

/**
 * Installs a Git pre-commit hook that invokes KleanGit scan --staged.
 */
public class HookInstaller {

    /**
     * Install the pre-commit hook.
     * @param rootPath the repository root directory
     * @param jarPath absolute path to kleangit.jar
     * @return true if installed successfully
     */
    public static boolean install(Path rootPath, String jarPath) throws IOException {
        Path gitDir = rootPath.resolve(".git");
        if (!Files.isDirectory(gitDir)) {
            System.err.println("Error: Not a git repository (no .git directory found).");
            return false;
        }

        Path hooksDir = gitDir.resolve("hooks");
        Files.createDirectories(hooksDir);

        Path hookFile = hooksDir.resolve("pre-commit");

        // Check if hook already exists
        if (Files.exists(hookFile)) {
            String existing = Files.readString(hookFile);
            if (existing.contains("kleangit")) {
                System.out.println("KleanGit pre-commit hook is already installed.");
                return true;
            }
            // Backup existing hook
            Path backup = hooksDir.resolve("pre-commit.backup");
            Files.copy(hookFile, backup, StandardCopyOption.REPLACE_EXISTING);
            System.out.println("Existing pre-commit hook backed up to pre-commit.backup");
        }

        // Write the hook script
        String hookScript = """
            #!/bin/sh
            # KleanGit pre-commit hook
            # Scans staged files for secrets and bloat before allowing commit.
            
            java -jar "%s" scan --staged
            EXIT_CODE=$?
            
            if [ $EXIT_CODE -ne 0 ]; then
                echo ""
                echo "KleanGit: Commit blocked due to findings. Fix issues or use 'git commit --no-verify' to bypass."
                exit $EXIT_CODE
            fi
            
            exit 0
            """.formatted(jarPath.replace("\\", "/"));

        Files.writeString(hookFile, hookScript);

        // Set executable permission
        hookFile.toFile().setExecutable(true, false);

        System.out.println("✅ KleanGit pre-commit hook installed successfully.");
        System.out.println("   Hook path: " + hookFile.toAbsolutePath());
        return true;
    }
}
