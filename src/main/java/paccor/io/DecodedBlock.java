package paccor.io;

import java.util.Optional;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509AttributeCertificateHolder;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.openssl.PEMKeyPair;

/**
 * One DER object or PEM block read by {@link EncodedObjectReader}.
 *
 * @param index position in the input, starting at 0
 * @param label PEM label, or {@link #DER_LABEL} for input that was not PEM
 * @param value the decoded object, or null if the block could not be decoded
 * @param relabeled true if a certificate block was decoded as the other certificate kind than its label states
 * @param problem why the block could not be decoded, or null
 */
public record DecodedBlock(int index, String label, Object value, boolean relabeled, String problem) {
    /**
     * Label used for input that was not PEM.
     */
    public static final String DER_LABEL = "DER";
    /**
     * Label used when there is no block to name, such as an unreadable file or malformed PEM.
     */
    public static final String UNKNOWN_LABEL = "?";

    static DecodedBlock decoded(int index, String label, Object value) {
        return new DecodedBlock(index, label, value, false, null);
    }

    static DecodedBlock failed(int index, String label, String problem) {
        return new DecodedBlock(index, label, null, false, problem);
    }

    /**
     * The value as the requested class. A key pair is offered as its private key or its public key.
     * @param type requested class, such as {@link X509CertificateHolder} or {@link PrivateKeyInfo}
     * @param <T> the requested class
     * @return the value, if it is of that class
     */
    public <T> Optional<T> as(Class<T> type) {
        return Optional.ofNullable(value)
                .map(decoded -> switch (decoded) {
                    case PEMKeyPair pair when type == PrivateKeyInfo.class -> pair.getPrivateKeyInfo();
                    case PEMKeyPair pair when type == SubjectPublicKeyInfo.class -> pair.getPublicKeyInfo();
                    default -> decoded;
                })
                .filter(type::isInstance)
                .map(type::cast);
    }

    /**
     * The value as an attribute certificate (a platform certificate).
     * @return the attribute certificate, if the block holds one
     */
    public Optional<X509AttributeCertificateHolder> attributeCertificate() {
        return as(X509AttributeCertificateHolder.class);
    }

    /**
     * The value as a public key certificate.
     * @return the certificate, if the block holds one
     */
    public Optional<X509CertificateHolder> publicKeyCertificate() {
        return as(X509CertificateHolder.class);
    }

    /**
     * Why the block could not be decoded.
     * @return the problem, if there was one
     */
    public Optional<String> problemDetail() {
        return Optional.ofNullable(problem);
    }

    /**
     * Describes the block for diagnostics: its position, its PEM label and what it decoded to.
     * @return a one-line description of the block
     */
    public String describe() {
        String content = Optional.ofNullable(value)
                .map(DecodedBlock::kind)
                .orElseGet(() -> problemDetail().orElse("not decoded"));
        return "#" + index + " [" + label + "] " + content + (relabeled ? " (label does not match content)" : "");
    }

    private static String kind(Object value) {
        return switch (value) {
            case X509AttributeCertificateHolder ignored -> "attribute certificate";
            case X509CertificateHolder ignored -> "public key certificate";
            case X509CRLHolder ignored -> "CRL";
            case PrivateKeyInfo ignored -> "private key";
            case PEMKeyPair ignored -> "private key";
            case SubjectPublicKeyInfo ignored -> "public key";
            default -> value.getClass().getSimpleName();
        };
    }
}
