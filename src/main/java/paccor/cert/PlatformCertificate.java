package paccor.cert;

import jakarta.validation.constraints.NotNull;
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
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509AttributeCertificateHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.CertException;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.asn1.x500.X500Name;
import lombok.extern.java.Log;
import lombok.Getter;
import lombok.NonNull;
import paccor.crypto.AlgorithmSupport;
import paccor.crypto.HashAlgorithm;
import paccor.model.CertificateReference;
import paccor.io.DecodedBlock;
import paccor.io.EncodedObjectReader;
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
        List<DecodedBlock> blocks = EncodedObjectReader.read(bytes);
        PlatformCertificate certificate = fromBlocks(file, blocks);
        Optional.ofNullable(certificate).flatMap(chosen -> blocks.stream()
                        .filter(DecodedBlock::relabeled)
                        .filter(block -> block.value() == chosen.getAttributeCertificate()
                                || block.value() == chosen.getPublicKeyCertificate())
                        .findFirst())
                .ifPresent(block -> log.warning("PEM block " + block.index() + " is labeled " + block.label()
                        + " but contains " + (block.attributeCertificate().isPresent() ? "an attribute" : "a public key")
                        + " certificate; reading it as one."));
        return certificate;
    }

    /**
     * The platform certificate among decoded blocks, chosen as {@link #load(byte[])} chooses it.
     * @param blocks the blocks, as {@link EncodedObjectReader#read(byte[])} returns them
     * @return the platform certificate, or null if the blocks hold no certificate
     */
    public static PlatformCertificate fromBlocks(@NonNull List<DecodedBlock> blocks) {
        return fromBlocks(null, blocks);
    }

    private static PlatformCertificate fromBlocks(File file, List<DecodedBlock> blocks) {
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

    private static Optional<X509AttributeCertificateHolder> firstAttributeCertificate(List<DecodedBlock> blocks) {
        return blocks.stream()
                .flatMap(block -> block.attributeCertificate().stream())
                .findFirst();
    }

    private static Optional<X509CertificateHolder> preferredPublicKeyCertificate(List<DecodedBlock> blocks) {
        List<X509CertificateHolder> candidates = blocks.stream()
                .flatMap(block -> block.publicKeyCertificate().stream())
                .toList();
        return candidates.stream()
                .filter(PlatformCertificate::carriesPlatformContent)
                .findFirst()
                .or(() -> candidates.stream().findFirst());
    }

    /**
     * Whether a public key certificate is a platform key certificate.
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
                    .map(usage -> Arrays.stream(usage.getUsages())
                                                            .map(KeyPurposeId::toOID)
                                                            .anyMatch(PLATFORM_KEY_PURPOSES::contains))
                    .orElse(false);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * Loads a platform certificate from a file, without throwing.
     * @param file a DER or PEM file
     * @return the certificate, or null if the file cannot be read or holds no platform certificate
     * @see #load(File)
     */
    public static PlatformCertificate loadSafe(@NonNull File file) {
        try {
            return load(file);
        } catch (Exception ignored) {}
        return null;
    }

    /**
     * Loads a platform certificate from DER or PEM bytes, without throwing.
     * @param bytes DER or PEM input
     * @return the certificate, or null if the input holds no platform certificate
     * @see #load(byte[])
     */
    public static PlatformCertificate loadSafe(@NotNull byte[] bytes) {
        try {
            return load(bytes);
        } catch (Exception ignored) {}
        return null;
    }

    /**
     * Reads the first attribute certificate of the input.
     * @param bytes DER or PEM input
     * @return the first attribute certificate in the input as a platform certificate, or null if there is none
     */
    public static PlatformCertificate fromAttributeCertificate(@NotNull byte[] bytes) {
        return firstAttributeCertificate(EncodedObjectReader.read(bytes))
                .map(ac -> fromAttributeCertificate(null, ac))
                .orElse(null);
    }

    private static PlatformCertificate fromAttributeCertificate(File file, @NonNull X509AttributeCertificateHolder ac) {
        return inspect(file, CertKind.AC, ac, null);
    }

    /**
     * Reads a public key certificate of the input.
     * @param bytes DER or PEM input
     * @return the preferred public key certificate in the input as a platform certificate (see {@link #load(byte[])}),
     *         or null if there is none
     */
    public static PlatformCertificate fromPublicKeyCertificate(@NotNull byte[] bytes) {
        return preferredPublicKeyCertificate(EncodedObjectReader.read(bytes))
                .map(pkc -> fromPublicKeyCertificate(null, pkc))
                .orElse(null);
    }

    private static PlatformCertificate fromPublicKeyCertificate(File file, @NonNull X509CertificateHolder pkc) {
        return inspect(file, CertKind.PKC, null, pkc);
    }

    /**
     * Whether this is a platform attribute certificate.
     * @return true for an attribute certificate
     */
    public boolean isAttributeCertificate() {
        return attributeCertificate != null;
    }

    /**
     * Whether this is a platform key certificate (a public key certificate).
     * @return true for a public key certificate
     */
    public boolean isPublicKeyCertificate() {
        return publicKeyCertificate != null;
    }

    /**
     * The kind of certificate.
     * @return AC or PKC
     */
    public CertKind certKind() {
        return certKind;
    }

    /**
     * The specification version used to read this certificate: the declared version, else the one its content follows.
     * @return the version, or null if it is not known
     */
    public CertSpecVersion resolvedSpecVersion() {
        return certSpecVersion;
    }

    /**
     * A reference to this certificate, without a trait category.
     * @return the reference
     */
    public CertificateReference toReference() {
        return toReference(null);
    }

    /**
     * A reference to this certificate.
     * @param traitCategory the trait category that identifies the certificate's type, or null
     * @return the reference
     */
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

    /**
     * The certificate's serial number.
     * @return the serial number
     */
    public BigInteger serialNumber() {
        return isAttributeCertificate()
                ? attributeCertificate.getSerialNumber()
                : publicKeyCertificate.getSerialNumber();
    }

    /**
     * An attribute of the certificate: from the attribute certificate's attributes, or from a public key certificate's
     * subject directory attributes.
     * @param oid the attribute type
     * @return the attribute, or null if the certificate has none of that type
     */
    public Attribute getAttribute(@NonNull ASN1ObjectIdentifier oid) {
        if (isAttributeCertificate()) {
            return getAttributeFromAttributeCertificate(attributeCertificate, oid);
        }
        if (isPublicKeyCertificate()) {
            return getAttributeFromPublicKeyCertificate(publicKeyCertificate, oid);
        }
        return null;
    }

    /**
     * Whether the certificate has an attribute with a value.
     * @param oid the attribute type
     * @return true if the attribute is present and has a first value
     */
    public boolean hasAttribute(@NonNull ASN1ObjectIdentifier oid) {
        Attribute attribute = getAttribute(oid);
        return attribute != null && attribute.getAttrValues() != null && attribute.getAttrValues().size() > 0
                && attribute.getAttrValues().getObjectAt(0) != null;
    }

    /**
     * Decodes the first value of an attribute.
     * @param <T> the decoded type
     * @param oid the attribute type
     * @param decoder decodes the value, such as a class's {@code getInstance}
     * @return the decoded value, or null if the attribute is absent or does not decode
     */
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

    /**
     * The tcgCredentialSpecification attribute: the version of the TCG Platform Certificate Profile the certificate
     * declares.
     * @return the declared version, or null if the attribute is absent or does not decode
     */
    public TCGSpecificationVersion declaredSpecification() {
        return attributeValue(TCGObjectIdentifier.tcgAtTcgCredentialSpecification, TCGSpecificationVersion::getInstance);
    }

    /**
     * Whether the certificate carries a version 1 platform configuration (Platform Certificate Profile 1.0).
     * @return true if the tcg-at-platformConfiguration-v1 attribute is present
     */
    public boolean hasPcv1() {
        return hasAttribute(TCGObjectIdentifier.tcgAtPlatformConfigurationV1);
    }

    /**
     * Whether the certificate carries a version 2 platform configuration (Platform Certificate Profile 1.1).
     * @return true if the tcg-at-platformConfiguration-v2 attribute is present
     */
    public boolean hasPcv2() {
        return hasAttribute(TCGObjectIdentifier.tcgAtPlatformConfigurationV2);
    }

    /**
     * Whether the certificate carries a version 3 platform configuration (Platform Certificate Profile 2.0).
     * @return true if the tcg-at-platformConfiguration-v3 attribute is present
     */
    public boolean hasPcv3() {
        return hasAttribute(TCGObjectIdentifier.tcgAtPlatformConfigurationV3);
    }

    /**
     * The specification version the certificate's content follows, by its platform configuration attribute.
     * @return the version, or null if there is no platform configuration
     */
    public CertSpecVersion actualSpecVersion() {
        if (hasPcv1()) return CertSpecVersion.V1_0;
        if (hasPcv2()) return CertSpecVersion.V1_1;
        if (hasPcv3()) return CertSpecVersion.V2_0;
        return null;
    }

    /**
     * An extension of the certificate.
     * @param oid the extension's OID
     * @return the extension, or null if the certificate has none with that OID
     */
    public Extension getExtension(@NonNull ASN1ObjectIdentifier oid) {
        if (publicKeyCertificate != null) {
            return publicKeyCertificate.getExtension(oid);
        }
        if (attributeCertificate != null && attributeCertificate.getExtensions() != null) {
            return attributeCertificate.getExtensions().getExtension(oid);
        }
        return null;
    }

    /**
     * The subject alternative name, which carries the platform identifiers.
     * @return the names, or null if the extension is absent or does not decode
     */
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

    /**
     * The tcgPlatformSpecification attribute.
     * @return the platform specification, or null if the attribute is absent or does not decode
     */
    public TCGPlatformSpecification platformSpecification() {
        return attributeValue(TCGObjectIdentifier.tcgAtTcgPlatformSpecification, TCGPlatformSpecification::getInstance);
    }

    /**
     * The platformConfigUri attribute.
     * @return the URI reference, or null if the attribute is absent or does not decode
     */
    public URIReference platformConfigUri() {
        return attributeValue(TCGObjectIdentifier.tcgAtPlatformConfigUri, URIReference::getInstance);
    }

    /**
     * An attribute whose value is a TraitMap (Platform Certificate Profile 2.0).
     * @param oid the attribute type
     * @return the trait map, or null if the attribute is absent or does not decode
     */
    public TraitMap traitMap(@NonNull ASN1ObjectIdentifier oid) {
        return attributeValue(oid, TraitMap::getInstance);
    }

    /**
     * Canonicalize whichever platform configuration attribute this certificate carries.
     * A present attribute with no components or properties yields an empty configuration.
     * @return PlatformConfigurationV3, or null if no platform configuration attribute is present, or it could not be decoded.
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

    /**
     * The certificates listed in the previousPlatformCertificates attribute.
     * @return the certificate identifier traits; empty if the attribute is absent
     */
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

    /**
     * Whether validation needs the previous platform certificates: they are listed, or this is a delta or rebase
     * certificate.
     * @return true if previous platform certificates are needed
     */
    public boolean requiresPreviousPlatformCertificates() {
        if (!previousPlatformCertificateTraits().isEmpty()) {
            return true;
        }
        return certType == CertType.DELTA || certType == CertType.REBASE;
    }

    /**
     * Whether this certificate builds on another. Does it list the other among its previous platform certificates?
     * @param anchor the certificate this one may build on. Can be null.
     * @return true if this certificate builds on the anchor
     */
    public boolean buildsOn(PlatformCertificate anchor) {
        if (anchor == null) {
            return false;
        }
        List<CertificateIdentifierTrait> previous = previousPlatformCertificateTraits();
        if (!previous.isEmpty()) {
            return previous.stream().anyMatch(trait -> anchor.identifies(trait.getTraitValue()));
        }
        return requiresPreviousPlatformCertificates() && PlatformCertificateHolders.holderMatches(this, anchor);
    }

    /**
     * Whether this is a delta platform certificate.
     * @return true for a delta certificate
     */
    public boolean isDelta() {
        return certType == CertType.DELTA;
    }

    /**
     * Verifies the certificate's signature.
     * @param verifierProvider verifier for the issuer's key
     * @return true if the signature verifies
     * @throws CertException if the signature cannot be checked
     */
    public boolean isSignatureValid(ContentVerifierProvider verifierProvider) throws CertException {
        if (publicKeyCertificate != null) {
            return publicKeyCertificate.isSignatureValid(verifierProvider);
        }
        if (attributeCertificate != null) {
            return attributeCertificate.isSignatureValid(verifierProvider);
        }
        return false;
    }

    /**
     * The certificate's signature value.
     * @return the signature bytes, or null if there is no certificate
     */
    public byte[] signatureBytes() {
        if (isAttributeCertificate()) {
            return attributeCertificate.getSignature();
        }
        if (isPublicKeyCertificate()) {
            return publicKeyCertificate.getSignature();
        }
        return null;
    }

    /**
     * Whether the certificate's issuer is among the given names.
     * @param issuer names to look for
     * @return true if one of them names this certificate's issuer
     */
    public boolean containsIssuer(GeneralNames issuer) {
        List<X500Name> thisIssuerNames = isAttributeCertificate()
                ? Arrays.asList(attributeCertificate.getIssuer().getNames())
                : List.of(publicKeyCertificate.getIssuer());
        return Arrays.stream(issuer.getNames())
                .filter(generalName -> generalName.getTagNo() == GeneralName.directoryName)
                .map(generalName -> X500Name.getInstance(generalName.getName()))
                .anyMatch(thisIssuerNames::contains);
    }

    /**
     * Whether a CertificateIdentifier identifies this certificate: a hashed identifier must match the hash over the
     * signature, and a generic identifier (IssuerSerial) must match the issuer and serial number.
     * @param trait the identifier, possibly null
     * @return true if every identifier it gives matches
     */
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
            if (HashAlgorithm.SHA1.getOid().equals(hashAlgorithm)) {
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

    /**
     * The version 1 platform configuration attribute.
     * @return the configuration, or null if the attribute is absent or does not decode
     */
    public PlatformConfiguration platformConfigurationV1() {
        return attributeValue(TCGObjectIdentifier.tcgAtPlatformConfigurationV1, PlatformConfiguration::getInstance);
    }

    /**
     * The version 2 platform configuration attribute.
     * @return the configuration, or null if the attribute is absent or does not decode
     */
    public PlatformConfigurationV2 platformConfigurationV2() {
        return attributeValue(TCGObjectIdentifier.tcgAtPlatformConfigurationV2, PlatformConfigurationV2::getInstance);
    }

    /**
     * The version 3 platform configuration attribute.
     * @return the configuration, or null if the attribute is absent or does not decode
     */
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

    /**
     * The start of the validity window.
     * @return notBefore, or null if there is no certificate
     */
    public Date extractNotBefore() {
        if (isPublicKeyCertificate()) {
            return getPublicKeyCertificate().getNotBefore();
        }
        if (isAttributeCertificate()) {
            return getAttributeCertificate().getNotBefore();
        }
        return null;
    }

    /**
     * The end of the validity window.
     * @return notAfter, or null if there is no certificate
     */
    public Date extractNotAfter() {
        if (isPublicKeyCertificate()) {
            return getPublicKeyCertificate().getNotAfter();
        }
        if (isAttributeCertificate()) {
            return getAttributeCertificate().getNotAfter();
        }
        return null;
    }

    /**
     * The signature algorithm of the certificate.
     * @return the algorithm, or null if there is no certificate
     */
    public AlgorithmIdentifier extractSignatureAlgorithm() {
        return isPublicKeyCertificate()
                ? getPublicKeyCertificate().getSignatureAlgorithm()
                : isAttributeCertificate()
                    ? getAttributeCertificate().getSignatureAlgorithm()
                    : null;
    }

    /**
     * The certificate's extensions.
     * @return the extensions, or null if there are none
     */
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
