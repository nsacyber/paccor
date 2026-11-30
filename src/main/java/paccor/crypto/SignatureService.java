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

    public static byte[] sign(byte[] tbs, AlgorithmIdentifier algId, File keyFile) throws PaccorException {
        PrivateKeyInfo pki = EncodedObjectReader.privateKey(keyFile).orElseThrow(() -> new InvalidKeyException(keyFile));
        return AlgorithmSupport.signWithBc(tbs, algId, pki);
    }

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

    public static ContentVerifierProvider buildWithDefault(X509CertificateHolder cert) throws OperatorCreationException {
        return VERIFIER_BUILDER.build(cert);
    }

    /**
     * @return the shared verifier builder for every signature algorithm paccor supports, including ML-DSA.
     */
    public static X509ContentVerifierProviderBuilder verifierBuilder() {
        return VERIFIER_BUILDER;
    }
}
