package paccor.exception;

import paccor.cli.ClientExitCodes;

/**
 * Exception thrown when a signature operation fails.
 */
public class SignatureFailedException extends PaccorException {
    /**
     * Creates the exception from the signer's error.
     * @param cause the error raised while signing; its message is shown to the user
     */
    public SignatureFailedException(Throwable cause) {
        super(ClientExitCodes.CRYPTO_ERROR, cause.getMessage(), cause);
    }

    /**
     * Constructs a new SignatureFailedException with the specified reason for the failure
     * and the underlying cause.
     *
     * @param reason the reason for the signature issue
     * @param cause the underlying cause of the failure
     */
    public SignatureFailedException(String reason, Throwable cause) {
        super(ClientExitCodes.CRYPTO_ERROR, "Signature operation failed: " + reason, cause);
    }
}
