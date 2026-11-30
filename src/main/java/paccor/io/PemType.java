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
    CERTIFICATE("CERTIFICATE", X509CertificateHolder.class),
    ATTRIBUTE_CERTIFICATE("ATTRIBUTE CERTIFICATE", X509AttributeCertificateHolder.class),
    X509_CRL("X509 CRL", X509CRLHolder.class),
    PUBLIC_KEY("PUBLIC KEY", SubjectPublicKeyInfo.class),
    PRIVATE_KEY("PRIVATE KEY", PrivateKeyInfo.class),
    RSA_PRIVATE_KEY("RSA PRIVATE KEY", PrivateKeyInfo.class),
    EC_PRIVATE_KEY("EC PRIVATE KEY", PrivateKeyInfo.class),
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
     * @return the label between {@code -----BEGIN } and {@code -----}, such as {@code ATTRIBUTE CERTIFICATE}
     */
    public String label() {
        return label;
    }

    /**
     * @return the class a block of this type decodes to
     */
    public Class<?> valueClass() {
        return valueClass;
    }

    public String header() {
        return "-----BEGIN " + label + "-----";
    }

    public String footer() {
        return "-----END " + label + "-----";
    }

    /**
     * @param der DER encoding
     * @return a PEM block of this type holding the encoding
     */
    public String toPem(byte[] der) {
        return header() + System.lineSeparator() + Base64.toBase64String(der) + System.lineSeparator() + footer();
    }

    /**
     * @param label PEM label
     * @return the type with that label, if paccor knows it
     */
    public static Optional<PemType> fromLabel(String label) {
        return Arrays.stream(values())
                .filter(type -> type.label.equals(label))
                .findFirst();
    }
}
