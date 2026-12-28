package paccor.cert;

import java.io.IOException;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Stream;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.Target;
import org.bouncycastle.asn1.x509.Targets;
import org.bouncycastle.cert.X509CertificateHolder;
import paccor.tcg.credential.CertificateIdentifier;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TraitMap;

/**
 * Whether a platform certificate is bound to an EK certificate, that is, references it as a Root of Trust.
 * <ul>
 *     <li>The holder of an attribute certificate names it: {@code baseCertificateID} holds its issuer and serial number
 *     (TCG Platform Certificate Profile 2.1, section 3.3.13; Platform Certificate Profile 1.1).</li>
 *     <li>The cryptographicAnchors attribute (Platform Certificate Profile 2.x, sections 3.3.15 and 4.2.2) holds a
 *     trait of category tcg-tr-cat-EKCertificate whose CertificateIdentifier identifies it. A public key certificate
 *     has no holder, so it is bound only this way. A delta lists the EK certificates it adds, such as a replacement
 *     TPM's, in its own cryptographic anchors.</li>
 *     <li>The Targeting Information extension (Platform Certificate Profile 1.1, section 3.2.9) holds "references to
 *     additional EK certificates not included in the Holder field": a targetName whose serialNumber RDN holds the EK
 *     certificate's serial number.</li>
 * </ul>
 */
public final class EndorsementCertificateBinding {

    private static final int DECIMAL = 10;

    private static final int HEXADECIMAL = 16;

    private EndorsementCertificateBinding() {
    }

    /**
     * Whether the platform certificate references the EK certificate in its holder, cryptographic anchors or Targeting
     * Information.
     * @param platformCertificate the platform certificate
     * @param ekCertificate the EK certificate
     * @return true if it is bound to the EK certificate
     */
    public static boolean isBoundTo(PlatformCertificate platformCertificate, X509CertificateHolder ekCertificate) {
        return holderNames(platformCertificate, ekCertificate)
                || anchorsReference(platformCertificate, ekCertificate)
                || targetingInformationReferences(platformCertificate, ekCertificate);
    }

    /**
     * Whether any certificate of a chain references the EK certificate.
     * @param chain the platform certificates of the chain
     * @param ekCertificate the EK certificate
     * @return true if the chain is bound to the EK certificate
     */
    public static boolean isBoundTo(Collection<PlatformCertificate> chain, X509CertificateHolder ekCertificate) {
        return chain.stream().anyMatch(certificate -> isBoundTo(certificate, ekCertificate));
    }

    /**
     * Whether the holder of an attribute certificate names the EK certificate.
     * @param platformCertificate the platform certificate
     * @param ekCertificate the EK certificate
     * @return true if it does. false for a public key certificate
     */
    public static boolean holderNames(PlatformCertificate platformCertificate, X509CertificateHolder ekCertificate) {
        return platformCertificate.isAttributeCertificate()
                && platformCertificate.getAttributeCertificate().getHolder().match(ekCertificate);
    }

    /**
     * Whether a cryptographicAnchors trait of category tcg-tr-cat-EKCertificate identifies the EK certificate. When
     * an identifier holds both a hashed and a generic identifier, both must match.
     * @param platformCertificate the platform certificate
     * @param ekCertificate the EK certificate
     * @return true if one does
     */
    public static boolean anchorsReference(PlatformCertificate platformCertificate,
                                           X509CertificateHolder ekCertificate) {
        List<CertificateIdentifier> anchors = ekAnchors(platformCertificate);
        if (anchors.isEmpty()) {
            return false;
        }
        PlatformCertificate ek = PlatformCertificate.fromPublicKeyCertificate(encoded(ekCertificate));
        return ek != null && anchors.stream().anyMatch(ek::identifies);
    }

    /**
     * Whether a target of the Targeting Information extension names the EK certificate: its serialNumber RDN holds
     * the certificate's serial number and its other RDNs are the certificate's subject.
     * @param platformCertificate the platform certificate
     * @param ekCertificate the EK certificate
     * @return true if a target names it
     */
    public static boolean targetingInformationReferences(PlatformCertificate platformCertificate,
                                                         X509CertificateHolder ekCertificate) {
        return targetNames(platformCertificate).stream().anyMatch(name -> names(name, ekCertificate));
    }

    /**
     * Whether the platform certificate references EK certificates besides its holder. The function will look in
     * the certificate's cryptographic anchors and in its Targeting Information for v1.1.
     * @param platformCertificate the platform certificate
     * @return true if it references any
     */
    public static boolean hasAdditionalReferences(PlatformCertificate platformCertificate) {
        return !ekAnchors(platformCertificate).isEmpty() || !targetNames(platformCertificate).isEmpty();
    }

    /**
     * The serial numbers of the EK certificates the platform certificate lists.
     * @param platformCertificate the platform certificate
     * @return the serial numbers, without duplicates
     */
    public static List<BigInteger> serialNumbers(PlatformCertificate platformCertificate) {
        Stream<BigInteger> holder = Optional.of(platformCertificate)
                .filter(PlatformCertificate::isAttributeCertificate)
                .filter(certificate -> !(certificate.isDelta()
                        && certificate.resolvedSpecVersion() == CertSpecVersion.V1_1))
                .map(certificate -> certificate.getAttributeCertificate().getHolder().getSerialNumber())
                .stream();
        Stream<BigInteger> anchors = ekAnchors(platformCertificate).stream()
                .map(CertificateIdentifier::getGenericCertIdentifier)
                .flatMap(Stream::ofNullable)
                .map(issuerSerial -> issuerSerial.getSerial().getValue());
        Stream<BigInteger> targets = targetNames(platformCertificate).stream()
                .flatMap(name -> Arrays.stream(name.getRDNs(BCStyle.SERIALNUMBER)))
                .map(rdn -> text(rdn.getFirst().getValue()))
                .flatMap(value -> Stream.of(parse(value, DECIMAL), parse(value, HEXADECIMAL)))
                .flatMap(Optional::stream);
        return Stream.of(holder, anchors, targets).flatMap(Function.identity()).distinct().toList();
    }

    private static List<CertificateIdentifier> ekAnchors(PlatformCertificate platformCertificate) {
        return Optional.ofNullable(platformCertificate.traitMap(TCGObjectIdentifier.tcgAtCryptographicAnchors))
                .map(TraitMap::flattenTraits).orElse(List.of()).stream()
                .filter(trait -> TCGObjectIdentifier.tcgTrCatEkCertificate.equals(trait.getTraitCategory()))
                .map(trait -> trait.getTraitValue() instanceof CertificateIdentifier identifier ? identifier : null)
                .flatMap(Stream::ofNullable)
                .toList();
    }

    private static List<X500Name> targetNames(PlatformCertificate platformCertificate) {
        return Optional.ofNullable(platformCertificate.extractExtensions())
                .map(extensions -> extensions.getExtension(Extension.targetInformation))
                .map(Extension::getParsedValue)
                .map(ASN1Sequence::getInstance).stream()
                .flatMap(sequence -> Arrays.stream(sequence.toArray()))
                .flatMap(element -> element instanceof ASN1Sequence targets
                        ? Arrays.stream(Targets.getInstance(targets).getTargets())
                        : Stream.of(Target.getInstance(element)))
                .map(Target::getTargetName)
                .flatMap(Stream::ofNullable)
                .filter(name -> name.getTagNo() == GeneralName.directoryName)
                .map(name -> X500Name.getInstance(name.getName()))
                .toList();
    }

    private static boolean names(X500Name target, X509CertificateHolder ekCertificate) {
        BigInteger serial = ekCertificate.getSerialNumber();
        boolean serialMatches = Arrays.stream(target.getRDNs(BCStyle.SERIALNUMBER))
                .map(rdn -> text(rdn.getFirst().getValue()))
                .anyMatch(value -> parse(value, DECIMAL).filter(serial::equals).isPresent()
                        || parse(value, HEXADECIMAL).filter(serial::equals).isPresent());
        return serialMatches && withoutSerialNumber(target).equals(withoutSerialNumber(ekCertificate.getSubject()));
    }

    private static X500Name withoutSerialNumber(X500Name name) {
        return new X500Name(Arrays.stream(name.getRDNs())
                .filter(rdn -> !BCStyle.SERIALNUMBER.equals(rdn.getFirst().getType()))
                .toArray(RDN[]::new));
    }

    private static String text(ASN1Encodable value) {
        return value instanceof ASN1String string ? string.getString() : value.toString();
    }

    private static Optional<BigInteger> parse(String value, int radix) {
        String digits = value.trim();
        if (radix == HEXADECIMAL) {
            digits = digits.replace(":", "").replaceFirst("^0[xX]", "");
        }
        try {
            return Optional.of(new BigInteger(digits, radix));
        } catch (NumberFormatException e) {
            return Optional.empty();
        }
    }

    private static byte[] encoded(X509CertificateHolder certificate) {
        try {
            return certificate.getEncoded();
        } catch (IOException e) {
            throw new IllegalArgumentException("The EK certificate cannot be encoded", e);
        }
    }
}
