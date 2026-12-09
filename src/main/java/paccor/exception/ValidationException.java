package paccor.exception;

import paccor.cli.ClientExitCodes;

/**
 * Validation of a certificate or its input failed.
 */
public class ValidationException extends PaccorException {
    /**
     * Creates the exception.
     * @param message what failed validation
     */
    public ValidationException(String message) {
        super(ClientExitCodes.VALIDATION_FAILED, message);
    }
}
