package paccor.cli;

/**
 * A command that takes the common options (logging).
 */
public interface HasCommonOptions {
    /**
     * The command's common options.
     * @return the options
     */
    CommonOptions commonOptions();
}
