package paccor.crypto;

import paccor.exception.PaccorException;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

/**
 * How a certificate is signed: with a local key, a PKCS #11 token, or a remote signing service.
 */
public interface SignatureStrategy {
    /**
     * Signs the content.
     * @param content the bytes to sign
     * @param algId the signature algorithm
     * @return the signature
     * @throws PaccorException if signing fails
     */
    byte[] sign(byte[] content, AlgorithmIdentifier algId) throws PaccorException;
    /**
     * Whether the key is local, so the signature can be checked against it before the certificate is written.
     * @return true for a local key
     */
    boolean isLocal();
}
