package paccor.crypto;

import java.io.File;
import java.io.OutputStream;
import java.util.logging.Level;
import lombok.extern.java.Log;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509ContentVerifierProviderBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.ContentVerifier;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import paccor.exception.InvalidKeyException;
import paccor.io.EncodedObjectReader;
import paccor.exception.PaccorException;

/**
 * Centralized signature utilities for CLI commands.
 * Uses AlgorithmSupport for algorithm-specific checks.
 */
@Log
public final class SignatureService {
    private static final PcBcContentVerifierProviderBuilder VERIFIER_BUILDER =
            new PcBcContentVerifierProviderBuilder(new DefaultDigestAlgorithmIdentifierFinder());

    private SignatureService() {}

    /**
     * Signs with a private key file.
     * @param tbs the bytes to sign
     * @param algId the signature algorithm
     * @param keyFile a PEM or DER private key
     * @return the signature
     * @throws PaccorException if the key cannot be read or signing fails
     */
    public static byte[] sign(byte[] tbs, AlgorithmIdentifier algId, File keyFile) throws PaccorException {
        PrivateKeyInfo pki = EncodedObjectReader.privateKey(keyFile).orElseThrow(() -> new InvalidKeyException(keyFile));
        return AlgorithmSupport.signWithBc(tbs, algId, pki);
    }

    /**
     * Verifies a signature with the key of a certificate file.
     * @param issuerCert the certificate file
     * @param algId the signature algorithm
     * @param tbs the signed bytes
     * @param sig the signature
     * @return true if the signature verifies
     */
    public static boolean verifyWithCert(File issuerCert, AlgorithmIdentifier algId, byte[] tbs, byte[] sig) {
        try {
            X509CertificateHolder cert = EncodedObjectReader.certificate(issuerCert)
                    .orElseThrow(() -> new IllegalArgumentException(issuerCert + " does not contain a certificate"));
            ContentVerifierProvider cvp = buildWithDefault(cert);
            ContentVerifier verifier = cvp.get(algId);
            try (OutputStream os = verifier.getOutputStream()) { os.write(tbs); }
            return verifier.verify(sig);
        } catch (Exception e) {
            log.log(Level.FINE, "Signature verification failed", e);
            return false;
        }
    }

    /**
     * A verifier for signatures made with a certificate's key.
     * @param cert the certificate
     * @return the verifier provider
     * @throws OperatorCreationException if the key cannot be used
     */
    public static ContentVerifierProvider buildWithDefault(X509CertificateHolder cert) throws OperatorCreationException {
        return VERIFIER_BUILDER.build(cert);
    }

    /**
     * The verifier builder paccor uses.
     * @return the shared verifier builder for every signature algorithm paccor supports, including ML-DSA.
     */
    public static X509ContentVerifierProviderBuilder verifierBuilder() {
        return VERIFIER_BUILDER;
    }
}
