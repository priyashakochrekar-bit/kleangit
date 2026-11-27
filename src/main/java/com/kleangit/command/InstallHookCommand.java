package com.kleangit.command;

import com.kleangit.git.HookInstaller;

import picocli.CommandLine.Command;

import java.io.File;
import java.net.URISyntaxException;
import java.nio.file.Path;
import java.util.concurrent.Callable;

/**
 * The `kleangit install-hook` subcommand.
 */
@Command(
    name = "install-hook",
    description = "Install a Git pre-commit hook that runs KleanGit scan --staged.",
    mixinStandardHelpOptions = true
)
public class InstallHookCommand implements Callable<Integer> {

    @Override
    public Integer call() {
        try {
            Path rootPath = Path.of(".").toAbsolutePath().normalize();

            // Determine JAR path
            String jarPath = resolveJarPath();

            boolean success = HookInstaller.install(rootPath, jarPath);
            return success ? 0 : 1;

        } catch (Exception e) {
            System.err.println("Failed to install hook: " + e.getMessage());
            return 1;
        }
    }

    /**
     * Resolve the absolute path to the running JAR file.
     */
    private String resolveJarPath() {
        try {
            // Try to get the JAR location from the class's code source
            File jarFile = new File(
                InstallHookCommand.class.getProtectionDomain()
                    .getCodeSource().getLocation().toURI()
            );
            return jarFile.getAbsolutePath();
        } catch (URISyntaxException e) {
            // Fallback: look for kleangit.jar in common locations
            File targetJar = new File("target/kleangit.jar");
            if (targetJar.exists()) {
                return targetJar.getAbsolutePath();
            }
            return "kleangit.jar";
        }
    }
}
