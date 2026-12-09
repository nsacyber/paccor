package paccor.io;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509AttributeCertificateHolder;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.util.encoders.Base64;

/**
 * The PEM types paccor reads and writes, with the PEM label and the class each decodes to.
 */
public enum PemType {
    /**
     * An X.509 public key certificate (RFC 7468).
     */
    CERTIFICATE("CERTIFICATE", X509CertificateHolder.class),
    /**
     * An attribute certificate (RFC 7468), the encoding of a platform certificate.
     */
    ATTRIBUTE_CERTIFICATE("ATTRIBUTE CERTIFICATE", X509AttributeCertificateHolder.class),
    /**
     * A certificate revocation list (RFC 7468).
     */
    X509_CRL("X509 CRL", X509CRLHolder.class),
    /**
     * A SubjectPublicKeyInfo (RFC 7468).
     */
    PUBLIC_KEY("PUBLIC KEY", SubjectPublicKeyInfo.class),
    /**
     * A PKCS #8 private key (RFC 7468).
     */
    PRIVATE_KEY("PRIVATE KEY", PrivateKeyInfo.class),
    /**
     * A PKCS #1 RSAPrivateKey (RFC 8017), as OpenSSL writes it.
     */
    RSA_PRIVATE_KEY("RSA PRIVATE KEY", PrivateKeyInfo.class),
    /**
     * An ECPrivateKey (RFC 5915).
     */
    EC_PRIVATE_KEY("EC PRIVATE KEY", PrivateKeyInfo.class),
    /**
     * A DSA private key in OpenSSL's traditional format.
     */
    DSA_PRIVATE_KEY("DSA PRIVATE KEY", PrivateKeyInfo.class);

    /**
     * Private key types, in the order DER input is tried.
     */
    public static final List<PemType> PRIVATE_KEYS = List.of(PRIVATE_KEY, RSA_PRIVATE_KEY, EC_PRIVATE_KEY, DSA_PRIVATE_KEY);

    private final String label;
    private final Class<?> valueClass;

    PemType(String label, Class<?> valueClass) {
        this.label = label;
        this.valueClass = valueClass;
    }

    /**
     * The PEM label of this type.
     * @return the label between {@code -----BEGIN } and {@code -----}, such as {@code ATTRIBUTE CERTIFICATE}
     */
    public String label() {
        return label;
    }

    /**
     * The class a block of this type decodes to.
     * @return the class a block of this type decodes to
     */
    public Class<?> valueClass() {
        return valueClass;
    }

    /**
     * The line that begins a PEM block of this type.
     * @return {@code -----BEGIN LABEL-----}
     */
    public String header() {
        return "-----BEGIN " + label + "-----";
    }

    /**
     * The line that ends a PEM block of this type.
     * @return {@code -----END LABEL-----}
     */
    public String footer() {
        return "-----END " + label + "-----";
    }

    /**
     * Encodes DER bytes as a PEM block of this type.
     * @param der DER encoding
     * @return a PEM block of this type holding the encoding
     */
    public String toPem(byte[] der) {
        return header() + System.lineSeparator() + Base64.toBase64String(der) + System.lineSeparator() + footer();
    }

    /**
     * Finds the type for a PEM label.
     * @param label PEM label
     * @return the type with that label, if paccor knows it
     */
    public static Optional<PemType> fromLabel(String label) {
        return Arrays.stream(values())
                .filter(type -> type.label.equals(label))
                .findFirst();
    }
}
