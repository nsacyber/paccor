package paccor.exception;

import paccor.cli.ClientExitCodes;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * An algorithm paccor cannot use, such as a signature algorithm with no signer.
 */
public class UnsupportedAlgorithmException extends PaccorException {
    /**
     * Creates the exception.
     * @param oid the algorithm's OID, or null if it is not known
     */
    public UnsupportedAlgorithmException(ASN1ObjectIdentifier oid) {
        super(ClientExitCodes.UNSUPPORTED_ALGORITHM, message(oid));
    }

    /**
     * Creates the exception from the error raised when the algorithm was requested.
     * @param cause the underlying error
     */
    public UnsupportedAlgorithmException(Throwable cause) {
        this(null, cause);
    }

    /**
     * Creates the exception.
     * @param oid the algorithm's OID, or null if it is not known
     * @param cause the underlying error
     */
    public UnsupportedAlgorithmException(ASN1ObjectIdentifier oid, Throwable cause) {
        super(ClientExitCodes.UNSUPPORTED_ALGORITHM, message(oid), cause);
    }

    private static String message(ASN1ObjectIdentifier oid) {
        return "Selected algorithm (" + (oid == null ? "OID not provided" : oid.getId()) + ") is not currently supported.";
    }
}
