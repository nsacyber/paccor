package paccor.json;

import paccor.cert.PlatformCertificate;
import paccor.model.CertificateReference;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.tcg.credential.TCGObjectIdentifier;

/**
 * Classifies FILE-backed cryptographic anchors into TCG certificate categories.
 *
 * Keep category detection here rather than in the deserializer so future
 * certificate inspection logic can grow without turning deserialization into
 * a large conditional block.
 */
public final class CryptographicAnchorClassifier {
    private CryptographicAnchorClassifier() {}

    /**
     * The trait category of a cryptographic anchor certificate: an EK, DevID, DICE or SPDM certificate.
     * @param certificate the certificate, possibly null
     * @return the category, or empty if the certificate is not recognized
     */
    public static Optional<ASN1ObjectIdentifier> classify(
            PlatformCertificate certificate) {
        if (certificate == null) {
            return Optional.empty();
        }

        return detectEkCertificate(certificate)
                .or(() -> detectDevIdCertificate(certificate))
                .or(() -> detectDiceCertificate(certificate))
                .or(() -> detectSpdmCertificate(certificate));
    }

    /**
     * A reference to a cryptographic anchor certificate, with its trait category, or tcg-tr-cat-genericCertificate when
     * it is not recognized.
     * @param certificate the certificate, possibly null
     * @return the reference; null for null
     */
    public static CertificateReference toReference(PlatformCertificate certificate) {
        if (certificate == null) {
            return null;
        }
        ASN1ObjectIdentifier category = classify(certificate)
                .orElse(TCGObjectIdentifier.tcgTrCatGenericCertificate);
        return certificate.toReference(category);
    }

    /**
     * Recognizes an EK certificate. Not implemented yet: always empty.
     * @param certificate the certificate
     * @return the EK certificate category, if it is one
     */
    public static Optional<ASN1ObjectIdentifier> detectEkCertificate(
            PlatformCertificate certificate) {
        // TODO: Identify EK certificates from subject/issuer/extension policy.
        return Optional.empty();
    }

    /**
     * Recognizes an IDevID or LDevID certificate. Not implemented yet: always empty.
     * @param certificate the certificate
     * @return the DevID certificate category, if it is one
     */
    public static Optional<ASN1ObjectIdentifier> detectDevIdCertificate(
            PlatformCertificate certificate) {
        // TODO: Identify I/LDevID certificates from relevant extension/profile markers.
        return Optional.empty();
    }

    /**
     * Recognizes a DICE certificate. Not implemented yet: always empty.
     * @param certificate the certificate
     * @return the DICE certificate category, if it is one
     */
    public static Optional<ASN1ObjectIdentifier> detectDiceCertificate(
            PlatformCertificate certificate) {
        // TODO: Identify DICE certificates from relevant extension/profile markers.
        return Optional.empty();
    }

    /**
     * Recognizes an SPDM certificate. Not implemented yet: always empty.
     * @param certificate the certificate
     * @return the SPDM certificate category, if it is one
     */
    public static Optional<ASN1ObjectIdentifier> detectSpdmCertificate(
            PlatformCertificate certificate) {
        // TODO: Identify SPDM certificates from profile or extension markers.
        return Optional.empty();
    }
}
