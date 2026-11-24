package paccor.cert;

import jakarta.validation.constraints.NotNull;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.IssuerSerial;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.util.Date;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.Vector;
import java.util.function.Function;
import lombok.Getter;
import lombok.NonNull;
import lombok.extern.java.Log;
import paccor.crypto.AlgorithmSupport;
import paccor.model.CertificateReference;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.x509.Attribute;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.SubjectDirectoryAttributes;
import org.bouncycastle.cert.X509AttributeCertificateHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.CertException;
import org.bouncycastle.operator.ContentVerifierProvider;
import paccor.normalization.PlatformConfigurationNormalizer;
import paccor.tcg.credential.ASN1Utils;
import paccor.tcg.credential.CertificateIdentifier;
import paccor.tcg.credential.CertificateIdentifierTrait;
import paccor.tcg.credential.HashedCertificateIdentifier;
import paccor.tcg.credential.PlatformConfiguration;
import paccor.tcg.credential.PlatformConfigurationV2;
import paccor.tcg.credential.PlatformConfigurationV3;
import paccor.tcg.credential.TCGCredentialType;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TCGPlatformSpecification;
import paccor.tcg.credential.TCGSpecificationVersion;
import paccor.tcg.credential.TraitMap;
import paccor.tcg.credential.URIReference;

/**
 * Unified AC/PKC facade for reading platform-certificate data without
 * branching at each call site.
 */
@Getter
@Log
public final class PlatformCertificate {
    private final File file;
    private final CertKind certKind;
    private final CertSpecVersion certSpecVersion;
    private final CertType certType;
    private final TCGCredentialType tcgCredentialType;
    private final CertificateIdentifier certificateIdentifier;
    private final X509AttributeCertificateHolder attributeCertificate;
    private final X509CertificateHolder publicKeyCertificate;

    private PlatformCertificate(
            File file,
            CertKind certKind,
            CertSpecVersion certSpecVersion,
            CertType certType,
            TCGCredentialType tcgCredentialType,
            CertificateIdentifier certificateIdentifier,
            X509AttributeCertificateHolder attributeCertificate,
            X509CertificateHolder publicKeyCertificate) {
        this.file = file;
        this.certKind = certKind;
        this.certSpecVersion = certSpecVersion;
        this.certType = certType;
        this.tcgCredentialType = tcgCredentialType;
        this.certificateIdentifier = certificateIdentifier;
        this.attributeCertificate = attributeCertificate;
        this.publicKeyCertificate = publicKeyCertificate;
    }

    /**
     * Load a platform certificate from a DER or PEM file. See {@link #load(byte[])} for how the certificate is
     * chosen when the file holds more than one.
     * @param file certificate file
     * @return the platform certificate, or null if the file cannot be read or holds no certificate
     */
    public static PlatformCertificate load(@NonNull File file) {
        return readBytes(file)
                .map(bytes -> load(file, bytes))
                .orElse(null);
    }

    /**
     * Load a platform certificate from DER or PEM bytes.
     * <p>
     * PEM input may hold several certificates, such as a platform certificate bundled with its CA. The first
     * attribute certificate is chosen. Without one, the first public key certificate that carries TCG platform
     * certificate content (platform attributes or a platform key purpose) is chosen, and otherwise the first
     * public key certificate. A certificate PEM block whose label does not match its content is still read.
     * @param bytes DER or PEM input
     * @return the platform certificate, or null if the input holds no certificate
     */
    public static PlatformCertificate load(@NotNull byte[] bytes) {
        return load(null, bytes);
    }

    private static PlatformCertificate load(File file, byte[] bytes) {
        List<CertificateBlockReader.DecodedBlock> blocks = CertificateBlockReader.read(bytes);
        return firstAttributeCertificate(blocks)
                .map(ac -> fromAttributeCertificate(file, ac))
                .or(() -> preferredPublicKeyCertificate(blocks).map(pkc -> fromPublicKeyCertificate(file, pkc)))
                .orElse(null);
    }

    private static Optional<byte[]> readBytes(File file) {
        try {
            return Optional.of(Files.readAllBytes(file.toPath()));
        } catch (IOException | RuntimeException e) {
            log.fine(() -> "Could not read certificate file " + file + ": " + e.getMessage());
            return Optional.empty();
        }
    }

    private static Optional<X509AttributeCertificateHolder> firstAttributeCertificate(
            List<CertificateBlockReader.DecodedBlock> blocks) {
        return blocks.stream()
                .flatMap(block -> block.attributeCertificate().stream())
                .findFirst();
    }

    private static Optional<X509CertificateHolder> preferredPublicKeyCertificate(
            List<CertificateBlockReader.DecodedBlock> blocks) {
        List<X509CertificateHolder> candidates = blocks.stream()
                .flatMap(block -> block.publicKeyCertificate().stream())
                .toList();
        return candidates.stream()
                .filter(PlatformCertificate::carriesPlatformContent)
                .findFirst()
                .or(() -> candidates.stream().findFirst());
    }

    /**
     * @param pkc public key certificate
     * @return true if the certificate carries TCG platform attributes in its subject directory attributes
     *         or a TCG platform key purpose
     */
    public static boolean carriesPlatformContent(X509CertificateHolder pkc) {
        return Optional.ofNullable(pkc)
                .map(certificate -> hasPlatformAttribute(certificate) || hasPlatformKeyPurpose(certificate))
                .orElse(false);
    }

    private static final Set<ASN1ObjectIdentifier> PLATFORM_ATTRIBUTE_OIDS = Set.of(
            TCGObjectIdentifier.tcgAtTcgCredentialSpecification,
            TCGObjectIdentifier.tcgAtTcgCredentialType,
            TCGObjectIdentifier.tcgAtTcgPlatformSpecification,
            TCGObjectIdentifier.tcgAtPlatformConfigurationV1,
            TCGObjectIdentifier.tcgAtPlatformConfigurationV2,
            TCGObjectIdentifier.tcgAtPlatformConfigurationV3);

    private static final Set<ASN1ObjectIdentifier> PLATFORM_KEY_PURPOSES = Set.of(
            TCGObjectIdentifier.tcgKpPlatformKeyCertificate,
            TCGObjectIdentifier.tcgKpDeltaPlatformKeyCertificate,
            TCGObjectIdentifier.tcgKpAdditionalPlatformKeyCertificate);

    private static boolean hasPlatformAttribute(X509CertificateHolder pkc) {
        try {
            return Optional.ofNullable(pkc.getExtension(Extension.subjectDirectoryAttributes))
                    .map(Extension::getParsedValue)
                    .map(SubjectDirectoryAttributes::getInstance)
                    .map(attributes -> ((Vector<?>) attributes.getAttributes()).stream()
                            .filter(Attribute.class::isInstance)
                            .map(Attribute.class::cast)
                            .anyMatch(attribute -> PLATFORM_ATTRIBUTE_OIDS.contains(attribute.getAttrType())))
                    .orElse(false);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static boolean hasPlatformKeyPurpose(X509CertificateHolder pkc) {
        try {
            return Optional.ofNullable(ExtendedKeyUsage.fromExtensions(pkc.getExtensions()))
                    .map(usage -> Arrays.stream(usage.getUsages()).anyMatch(PLATFORM_KEY_PURPOSES::contains))
                    .orElse(false);
        } catch (RuntimeException e) {
            return false;
        }
    }

    public static PlatformCertificate loadSafe(@NonNull File file) {
        try {
            return load(file);
        } catch (Exception ignored) {}
        return null;
    }

    public static PlatformCertificate loadSafe(@NotNull byte[] bytes) {
        try {
            return load(bytes);
        } catch (Exception ignored) {}
        return null;
    }

    /**
     * @param bytes DER or PEM input
     * @return the first attribute certificate in the input as a platform certificate, or null if there is none
     */
    public static PlatformCertificate fromAttributeCertificate(@NotNull byte[] bytes) {
        return firstAttributeCertificate(CertificateBlockReader.read(bytes))
                .map(ac -> fromAttributeCertificate(null, ac))
                .orElse(null);
    }

    private static PlatformCertificate fromAttributeCertificate(
            File file,
            @NonNull X509AttributeCertificateHolder ac) {
        return inspect(file, CertKind.AC, ac, null);
    }

    /**
     * @param bytes DER or PEM input
     * @return the preferred public key certificate in the input as a platform certificate (see {@link #load(byte[])}),
     *         or null if there is none
     */
    public static PlatformCertificate fromPublicKeyCertificate(@NotNull byte[] bytes) {
        return preferredPublicKeyCertificate(CertificateBlockReader.read(bytes))
                .map(pkc -> fromPublicKeyCertificate(null, pkc))
                .orElse(null);
    }

    private static PlatformCertificate fromPublicKeyCertificate(
            File file,
            @NonNull X509CertificateHolder pkc) {
        return inspect(file, CertKind.PKC, null, pkc);
    }

    public boolean isAttributeCertificate() {
        return attributeCertificate != null;
    }

    public boolean isPublicKeyCertificate() {
        return publicKeyCertificate != null;
    }

    public CertKind certKind() {
        return certKind;
    }

    public CertSpecVersion resolvedSpecVersion() {
        return certSpecVersion;
    }

    public CertificateReference toReference() {
        return toReference(null);
    }

    public CertificateReference toReference(ASN1ObjectIdentifier traitCategory) {
        return CertificateReference.builder()
                .file(file != null ? file.getPath() : null)
                .certKind(certKind)
                .certSpecVersion(certSpecVersion)
                .certType(certType)
                .tcgCredentialType(tcgCredentialType)
                .certificateIdentifier(certificateIdentifier)
                .traitCategory(traitCategory)
                .build();
    }

    public BigInteger serialNumber() {
        return isAttributeCertificate()
                ? attributeCertificate.getSerialNumber()
                : publicKeyCertificate.getSerialNumber();
    }

    public Attribute getAttribute(@NonNull ASN1ObjectIdentifier oid) {
        if (isAttributeCertificate()) {
            return getAttributeFromAttributeCertificate(attributeCertificate, oid);
        }
        if (isPublicKeyCertificate()) {
            return getAttributeFromPublicKeyCertificate(publicKeyCertificate, oid);
        }
        return null;
    }

    public boolean hasAttribute(@NonNull ASN1ObjectIdentifier oid) {
        Attribute attribute = getAttribute(oid);
        return attribute != null && attribute.getAttrValues() != null && attribute.getAttrValues().size() > 0
                && attribute.getAttrValues().getObjectAt(0) != null;
    }

    public <T> T attributeValue(ASN1ObjectIdentifier oid, Function<Object, T> decoder) {
        Attribute attribute = getAttribute(oid);
        if (attribute == null || attribute.getAttrValues() == null || attribute.getAttrValues().size() == 0) {
            return null;
        }
        ASN1Encodable value = attribute.getAttrValues().getObjectAt(0);
        try {
            return decoder.apply(value);
        } catch (Exception ignored) {
            return null;
        }
    }

    /**
     * Explain why an attribute that is present cannot be decoded.
     * @param oid attribute type
     * @param decoder decoder for the attribute's first value
     * @return the decoding error, or empty if the attribute is absent or decodes
     */
    public Optional<String> attributeDecodeFailure(ASN1ObjectIdentifier oid, Function<Object, ?> decoder) {
        return Optional.ofNullable(getAttribute(oid))
                .map(Attribute::getAttrValues)
                .filter(values -> values.size() > 0)
                .map(values -> values.getObjectAt(0))
                .flatMap(value -> decodeFailure(value, decoder));
    }

    private static Optional<String> decodeFailure(Object value, Function<Object, ?> decoder) {
        try {
            return decoder.apply(value) == null ? Optional.of("value decoded to nothing") : Optional.empty();
        } catch (RuntimeException e) {
            return  Optional.of(
                            Optional.ofNullable(e.getMessage())
                                    .orElse(e.getClass().getSimpleName())
                    );
        }
    }

    private TCGCredentialType credentialType() {
        return attributeValue(TCGObjectIdentifier.tcgAtTcgCredentialType, TCGCredentialType::getInstance);
    }

    public TCGSpecificationVersion declaredSpecification() {
        return attributeValue(TCGObjectIdentifier.tcgAtTcgCredentialSpecification, TCGSpecificationVersion::getInstance);
    }

    public boolean hasPcv1() {
        return hasAttribute(TCGObjectIdentifier.tcgAtPlatformConfigurationV1);
    }

    public boolean hasPcv2() {
        return hasAttribute(TCGObjectIdentifier.tcgAtPlatformConfigurationV2);
    }

    public boolean hasPcv3() {
        return hasAttribute(TCGObjectIdentifier.tcgAtPlatformConfigurationV3);
    }

    public CertSpecVersion actualSpecVersion() {
        if (hasPcv1()) return CertSpecVersion.V1_0;
        if (hasPcv2()) return CertSpecVersion.V1_1;
        if (hasPcv3()) return CertSpecVersion.V2_0;
        return null;
    }

    public Extension getExtension(@NonNull ASN1ObjectIdentifier oid) {
        if (publicKeyCertificate != null) {
            return publicKeyCertificate.getExtension(oid);
        }
        if (attributeCertificate != null && attributeCertificate.getExtensions() != null) {
            return attributeCertificate.getExtensions().getExtension(oid);
        }
        return null;
    }

    public GeneralNames subjectAlternativeNames() {
        ASN1Primitive parsed = Optional.ofNullable(getExtension(ExtensionContext.subjectAlternativeName.getOid()))
                .map(Extension::getParsedValue)
                .map(ASN1Primitive.class::cast)
                .orElse(null);
        if (parsed == null) {
            return null;
        }
        try {
            return GeneralNames.getInstance(parsed);
        } catch (Exception ignored) {
            return null;
        }
    }

    public TCGPlatformSpecification platformSpecification() {
        return attributeValue(TCGObjectIdentifier.tcgAtTcgPlatformSpecification, TCGPlatformSpecification::getInstance);
    }

    public URIReference platformConfigUri() {
        return attributeValue(TCGObjectIdentifier.tcgAtPlatformConfigUri, URIReference::getInstance);
    }

    public TraitMap traitMap(@NonNull ASN1ObjectIdentifier oid) {
        return attributeValue(oid, TraitMap::getInstance);
    }

    /**
     * Canonicalize whichever platform configuration attribute this certificate carries.
     * A present attribute with no components or properties yields an empty configuration.
     * @return PlatformConfigurationV3, or null if no platform configuration attribute is present or it could not be decoded.
     */
    public PlatformConfigurationV3 canonicalizedPlatformConfigurationV3() {
        if (hasPcv1()) {
            PlatformConfiguration decoded = platformConfigurationV1();
            return decoded == null ? null : emptyIfNull(PlatformConfigurationNormalizer.canonicalize(decoded));
        }
        if (hasPcv2()) {
            PlatformConfigurationV2 decoded = platformConfigurationV2();
            return decoded == null ? null : emptyIfNull(PlatformConfigurationNormalizer.canonicalize(decoded));
        }
        if (hasPcv3()) {
            PlatformConfigurationV3 decoded = platformConfigurationV3();
            return decoded == null ? null : emptyIfNull(PlatformConfigurationNormalizer.canonicalize(decoded));
        }
        return null;
    }

    private static PlatformConfigurationV3 emptyIfNull(PlatformConfigurationV3 configuration) {
        return Optional.ofNullable(configuration).orElseGet(() -> PlatformConfigurationV3.builder().build());
    }

    public List<CertificateIdentifierTrait> previousPlatformCertificateTraits() {
        Attribute attr = getAttribute(TCGObjectIdentifier.tcgAtPreviousPlatformCertificates);
        boolean proceed = Optional.ofNullable(attr)
                .map(Attribute::getAttrValues)
                .map(values -> values.size() > 0)
                .orElse(false);
        if (!proceed) {
            return List.of();
        }

        ASN1Encodable value = attr.getAttrValues().getObjectAt(0);
        ASN1Sequence sequence = ASN1Utils.getSequence(value);
        if (sequence == null) {
            return List.of();
        }

        return TraitMap.fromASN1Sequence(sequence).get(CertificateIdentifierTrait.class);
    }

    public boolean requiresPreviousPlatformCertificates() {
        if (!previousPlatformCertificateTraits().isEmpty()) {
            return true;
        }
        return certType == CertType.DELTA || certType == CertType.REBASE;
    }

    public boolean isDelta() {
        return certType == CertType.DELTA;
    }

    public boolean isSignatureValid(ContentVerifierProvider verifierProvider) throws CertException {
        if (publicKeyCertificate != null) {
            return publicKeyCertificate.isSignatureValid(verifierProvider);
        }
        if (attributeCertificate != null) {
            return attributeCertificate.isSignatureValid(verifierProvider);
        }
        return false;
    }

    public byte[] signatureBytes() {
        if (isAttributeCertificate()) {
            return attributeCertificate.getSignature();
        }
        if (isPublicKeyCertificate()) {
            return publicKeyCertificate.getSignature();
        }
        return null;
    }

    public boolean containsIssuer(GeneralNames issuer) {
        List<X500Name> thisIssuerNames = isAttributeCertificate()
                ? Arrays.asList(attributeCertificate.getIssuer().getNames())
                : List.of(publicKeyCertificate.getIssuer());
        return Arrays.stream(issuer.getNames())
                .filter(generalName -> generalName.getTagNo() == GeneralName.directoryName)
                .map(generalName -> X500Name.getInstance(generalName.getName()))
                .anyMatch(thisIssuerNames::contains);
    }

    public boolean identifies(CertificateIdentifier trait) {
        return Optional.ofNullable(trait)
                .filter(identifier -> identifier.getHashedCertIdentifier() != null
                        || identifier.getGenericCertIdentifier() != null)
                .filter(identifier -> Optional.ofNullable(identifier.getHashedCertIdentifier())
                        .map(this::matches)
                        .orElse(true))
                .filter(identifier -> Optional.ofNullable(identifier.getGenericCertIdentifier())
                        .map(this::matches)
                        .orElse(true))
                .isPresent();
    }

    private boolean matches(HashedCertificateIdentifier identifier) {
        try {
            ASN1ObjectIdentifier hashAlgorithm = identifier.getHashAlgorithm().getAlgorithm();
            if (AlgorithmSupport.isSha1Digest(hashAlgorithm)) {
                log.warning("WARNING: A certificate identifier uses SHA-1; SHA-1 is deprecated and should only be used for legacy compatibility.");
            }
            byte[] expected = identifier.getHashOverSignatureValue().getOctets();
            byte[] actual = AlgorithmSupport.digest(signatureBytes(), hashAlgorithm);
            return MessageDigest.isEqual(expected, actual);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private boolean matches(IssuerSerial identifier) {
        return identifier.getSerial().hasValue(serialNumber()) && containsIssuer(identifier.getIssuer());
    }

    public PlatformConfiguration platformConfigurationV1() {
        return attributeValue(TCGObjectIdentifier.tcgAtPlatformConfigurationV1, PlatformConfiguration::getInstance);
    }

    public PlatformConfigurationV2 platformConfigurationV2() {
        return attributeValue(TCGObjectIdentifier.tcgAtPlatformConfigurationV2, PlatformConfigurationV2::getInstance);
    }

    public PlatformConfigurationV3 platformConfigurationV3() {
        return attributeValue(TCGObjectIdentifier.tcgAtPlatformConfigurationV3, PlatformConfigurationV3::getInstance);
    }

    private static PlatformCertificate inspect(
            File file,
            CertKind certKind,
            X509AttributeCertificateHolder ac,
            X509CertificateHolder pkc) {
        PlatformCertificate certificate = new PlatformCertificate(file, certKind, null, null, null, null, ac, pkc);
        TCGCredentialType credentialType = certificate.credentialType();
        TCGSpecificationVersion declaredSpec = certificate.declaredSpecification();
        CertSpecVersion actualSpec = certificate.actualSpecVersion();
        CertSpecVersion expectedSpec = CertSpecVersion.fromTcgSpecVersion(declaredSpec);
        CertSpecVersion resolvedSpec = actualSpec != null ? actualSpec : expectedSpec;
        CertType certType = credentialType != null
                ? CertTypeResolver.fromOid(credentialType.getCertificateType())
                : (resolvedSpec == CertSpecVersion.V1_0 ? CertType.BASE : null);
        CertificateIdentifier certificateIdentifier = ac != null
                ? CertificateIdentifier.fromAC(ac)
                : CertificateIdentifier.fromPKC(pkc);
        return new PlatformCertificate(
                file,
                certKind,
                resolvedSpec,
                certType,
                credentialType,
                certificateIdentifier,
                ac,
                pkc);
    }

    public Date extractNotBefore() {
        if (isPublicKeyCertificate()) {
            return getPublicKeyCertificate().getNotBefore();
        }
        if (isAttributeCertificate()) {
            return getAttributeCertificate().getNotBefore();
        }
        return null;
    }

    public Date extractNotAfter() {
        if (isPublicKeyCertificate()) {
            return getPublicKeyCertificate().getNotAfter();
        }
        if (isAttributeCertificate()) {
            return getAttributeCertificate().getNotAfter();
        }
        return null;
    }

    public AlgorithmIdentifier extractSignatureAlgorithm() {
        return isPublicKeyCertificate()
                ? getPublicKeyCertificate().getSignatureAlgorithm()
                : isAttributeCertificate()
                    ? getAttributeCertificate().getSignatureAlgorithm()
                    : null;
    }

    public Extensions extractExtensions() {
        return isPublicKeyCertificate()
                ? getPublicKeyCertificate().getExtensions()
                : isAttributeCertificate()
                    ? getAttributeCertificate().getExtensions()
                    : null;
    }

    private static Attribute getAttributeFromAttributeCertificate(
            @NonNull X509AttributeCertificateHolder ac,
            @NonNull ASN1ObjectIdentifier oid) {
        Attribute[] attributes = ac.getAttributes(oid);
        for (Attribute attribute : attributes) {
            if (attribute != null && attribute.getAttrType().equals(oid)) {
                return attribute;
            }
        }
        return null;
    }

    private static Attribute getAttributeFromPublicKeyCertificate(
            @NonNull X509CertificateHolder pkc,
            @NonNull ASN1ObjectIdentifier oid) {
        Extension extension = pkc.getExtension(Extension.subjectDirectoryAttributes);
        if (extension == null || extension.getParsedValue() == null) {
            return null;
        }
        Vector<?> attributes = SubjectDirectoryAttributes.getInstance(extension.getParsedValue()).getAttributes();
        return attributes.stream()
                .filter(Attribute.class::isInstance)
                .map(Attribute.class::cast)
                .filter(attribute -> Objects.equals(attribute.getAttrType(), oid))
                .findFirst()
                .orElse(null);
    }
}
