package paccor.cli;

import paccor.cli.pv.VersionProvider;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine;

/**
 * The {@code paccor} command, whose subcommands are {@code certgen}, {@code assemble}, {@code validate} and
 * {@code view}.
 */
@Command(name = "paccor", description = "Platform Certificate Creator CLI", mixinStandardHelpOptions = true,
    versionProvider = VersionProvider.class,
    subcommands = {
        CertGenCmd.class,
        AssembleCmd.class,
        ValidateCmd.class,
        ViewCmd.class
    }
)
public class RootCmd implements Runnable, HasCommonOptions {

    /**
     * Creates the command; picocli sets its options from the command line.
     */
    public RootCmd() {
    }

    @Mixin
    private CommonOptions common;

    @Override
    public CommonOptions commonOptions() {
        return common;
    }

    @Override
    public void run() {
        CommandLine.usage(this, System.out);
    }

    /**
     * Runs the command line and exits with its exit code.
     * @param args the arguments
     */
    public static void main(String[] args) {
        System.exit(commandLine().execute(args));
    }

    /**
     * The command line with paccor's execution strategy, error handling and exit codes.
     * @return the command line
     */
    public static CommandLine commandLine() {
        RootCmd rootCmd = new RootCmd();
        CommandLine cmd = new CommandLine(rootCmd);
        cmd.setExecutionStrategy(new RootCmdStrategy(new CommandLine.RunLast()));
        cmd.setExecutionExceptionHandler(new RootCmdExceptionHandler());
        cmd.setParameterExceptionHandler((ex, args) -> {
            CommandLine commandLine = ex.getCommandLine();
            commandLine.getErr().println("Error: " + ex.getMessage());
            return ClientExitCodes.USAGE_ERROR.code();
        });
        return cmd;
    }

    /**
     * The common options of the subcommand a parse result ran.
     * @param pr the parse result, possibly null
     * @return the options, or null if the subcommand has none
     */
    public static final CommonOptions extractCommonOptions(CommandLine.ParseResult pr) {
        if (pr != null && !pr.asCommandLineList().isEmpty()) {
            Object leaf = pr.asCommandLineList().get(pr.asCommandLineList().size() - 1).getCommand();
            if (leaf instanceof HasCommonOptions h) {
                return h.commonOptions();
            }
        }
        return null;
    }

    /**
     * The common options of a command, or of the subcommand a parse result ran.
     * @param cmd the command line
     * @param pr the parse result, possibly null
     * @return the options, or null if neither has them
     */
    public static final CommonOptions extractCommonOptions(CommandLine cmd, CommandLine.ParseResult pr) {
        Object commandObj = cmd.getCommand();
        if (commandObj instanceof HasCommonOptions h) {
            return h.commonOptions();
        }
        return extractCommonOptions(pr);
    }
}
