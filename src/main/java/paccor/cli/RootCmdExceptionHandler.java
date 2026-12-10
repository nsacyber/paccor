package paccor.cli;

import java.io.FileNotFoundException;
import java.nio.file.AccessDeniedException;
import java.util.Locale;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import paccor.exception.PaccorException;
import picocli.CommandLine;

/**
 * Turns an exception from a command into an exit code: a PaccorException's own code, and RUNTIME_ERROR for anything
 * else. The error is logged, with its stack trace when logging to a file.
 */
public class RootCmdExceptionHandler implements CommandLine.IExecutionExceptionHandler {

    /**
     * Creates the handler.
     */
    public RootCmdExceptionHandler() {
    }

    @Override
    public int handleExecutionException(Exception ex, CommandLine cmd, CommandLine.ParseResult pr) {
        CommonOptions opts = RootCmd.extractCommonOptions(cmd, pr);

        Throwable cause = (ex instanceof CommandLine.ExecutionException && ex.getCause() != null)
                ? ex.getCause()
                : ex;

        if (cause instanceof PaccorException pe) {
            if (opts != null) {
                LogBootstrap.init(opts.logLevel, opts.logFile, opts.quiet);
            }
            Logger logger = Logger.getLogger(cmd.getCommandName());
            if (shouldLogThrowable(opts)) {
                logger.log(Level.SEVERE, "Command failed", pe);
            } else {
                logger.log(Level.SEVERE, "Command failed: {0}", toUserMessage(pe));
            }
            return pe.getExitCode().code();
        }

        if (opts != null) {
            LogBootstrap.init(opts.logLevel, opts.logFile, opts.quiet);
        }
        Logger logger = Logger.getLogger(cmd.getCommandName());
        if (shouldLogThrowable(opts)) {
            logger.log(Level.SEVERE, "Unexpected error", cause);
        } else {
            logger.log(Level.SEVERE, "Unexpected error: {0}", cause.getMessage());
        }
        return ClientExitCodes.RUNTIME_ERROR.code();
    }

    private static boolean shouldLogThrowable(CommonOptions opts) {
        return opts != null && opts.logFile != null;
    }

    private static String toUserMessage(PaccorException pe) {
        Throwable root = rootCause(pe);
        if (isPermissionDenied(root)) {
            return "Permission denied while reading input file: " + root.getMessage();
        }
        return Optional.of(root)
                .filter(cause -> cause != pe)
                .map(Throwable::getMessage)
                .filter(reason -> !reason.isBlank() && !reason.equals(pe.getUserMessage()))
                .map(reason -> pe.getUserMessage() + " Cause: " + reason)
                .orElse(pe.getUserMessage());
    }

    private static Throwable rootCause(Throwable t) {
        Throwable curr = t;
        while (curr.getCause() != null && curr.getCause() != curr) {
            curr = curr.getCause();
        }
        return curr;
    }

    private static boolean isPermissionDenied(Throwable t) {
        if (t instanceof AccessDeniedException) {
            return true;
        }
        if (t instanceof FileNotFoundException && t.getMessage() != null) {
            return t.getMessage().toLowerCase(Locale.ROOT).contains("permission denied");
        }
        return false;
    }
}
