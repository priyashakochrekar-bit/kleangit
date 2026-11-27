package com.kleangit;

import com.kleangit.command.InstallHookCommand;
import com.kleangit.command.ScanCommand;
import com.kleangit.command.WebCommand;

import picocli.CommandLine;
import picocli.CommandLine.Command;

/**
 * KleanGit — DevSecOps CLI tool.
 *
 * Scans repositories for leaked secrets, file bloat, and unused dependencies.
 */
@Command(
    name = "kleangit",
    version = "KleanGit 1.0.0",
    description = "DevSecOps CLI: scan for secrets, bloat, and unused dependencies.",
    mixinStandardHelpOptions = true,
    subcommands = {
        ScanCommand.class,
        InstallHookCommand.class,
        WebCommand.class
    }
)
public class KleanGitApp implements Runnable {

    @Override
    public void run() {
        // If called without subcommand, show usage
        CommandLine.usage(this, System.out);
    }

    public static void main(String[] args) {
        int exitCode = new CommandLine(new KleanGitApp()).execute(args);
        System.exit(exitCode);
    }
}
