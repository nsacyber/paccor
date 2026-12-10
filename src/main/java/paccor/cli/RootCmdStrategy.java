package paccor.cli;

import picocli.CommandLine;

/**
 * Starts logging with the command's common options, then runs the command with the delegate strategy.
 */
public final class RootCmdStrategy implements CommandLine.IExecutionStrategy {
    private final CommandLine.IExecutionStrategy delegate;

    /**
     * Creates a new RootCmdStrategy.
     * @param delegate the strategy that runs the command
     */
    public RootCmdStrategy(CommandLine.IExecutionStrategy delegate) {
        this.delegate = delegate;
    }

    @Override
    public int execute(CommandLine.ParseResult pr) {
        CommonOptions opts = RootCmd.extractCommonOptions(pr);

        if (opts != null) {
            LogBootstrap.init(opts.logLevel, opts.logFile, opts.quiet);
        }

        return delegate.execute(pr);
    }
}
