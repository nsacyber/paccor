package paccor.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonSetter;
import java.io.File;
import java.math.BigInteger;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Callable;
import lombok.Builder;
import lombok.Data;
import lombok.Singular;
import lombok.extern.java.Log;
import paccor.cert.CertType;
import paccor.cert.CertificateResolver;
import paccor.cert.ExtensionContext;
import paccor.cert.PlatformCertificate;
import paccor.cert.SubjectAlternativeNameHelper;
import paccor.json.AttributesJsonHelper;
import paccor.json.DerStringDeserializer;
import paccor.json.HardwareManifestJsonHelper;
import paccor.json.ObjectMapperFactory;
import paccor.json.ResolvedCertificateReferenceMap;
import paccor.normalization.PlatformConfigurationNormalizer;
import paccor.tcg.credential.ASN1Utils;
import paccor.tcg.credential.ComponentIdentifierV11Trait;
import paccor.tcg.credential.EnumWithStringValue;
import paccor.tcg.credential.PlatformConfiguration;
import paccor.tcg.credential.PlatformConfigurationV2;
import paccor.tcg.credential.PlatformConfigurationV3;
import paccor.tcg.credential.TBBSecurityAssertions;
import paccor.tcg.credential.TCPASpecVersion;
import paccor.tcg.credential.TCGCredentialType;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TCGPlatformSpecification;
import paccor.tcg.credential.TCGSpecificationVersion;
import paccor.tcg.credential.TPMSecurityAssertions;
import paccor.tcg.credential.TPMSpecification;
import paccor.tcg.credential.Trait;
import paccor.tcg.credential.TraitCollection;
import paccor.tcg.credential.TraitMap;
import tools.jackson.databind.annotation.JsonDeserialize;

/**
 * Canonical platform certificate information model.
 * Stores certificate envelope data plus the canonical TCG ASN.1-backed objects used for generation and validation.
 */
@Builder(toBuilder = true)
@Data
@Log
@JsonIgnoreProperties(ignoreUnknown = true)
public class PlatformCertificateInformationModel {
    private BigInteger certSerialNumber;
    private Date notBefore;
    private Date notAfter;
    private Boolean isDelta;
    private HolderInfo holder;
    private NameInfo issuer;
    private SubjectInfo subject;
    @JsonDeserialize(using = DerStringDeserializer.class)
    private TCGPlatformSpecification tcgPlatformSpecification;
    @JsonDeserialize(using = DerStringDeserializer.class)
    private TCGSpecificationVersion tcgCredentialSpecification;
    @JsonDeserialize(using = DerStringDeserializer.class)
    private TBBSecurityAssertions tbbSecurityAssertions;
    @JsonDeserialize(using = DerStringDeserializer.class)
    private TCPASpecVersion tcpaSpecificationVersion;
    private String tpmManufacturer;
    private String tpmModel;
    private String tpmVersion;
    @JsonDeserialize(using = DerStringDeserializer.class)
    private TPMSpecification tpmSpecification;
    @JsonDeserialize(using = DerStringDeserializer.class)
    private TPMSecurityAssertions tpmSecurityAssertions;
    private TCGCredentialType tcgCredentialType;
    private TraitMap previousPlatformCertificates;
    private List<CertificateReference> previousPlatformCertificateObjects;
    private TraitMap cryptographicAnchors;
    private List<CertificateReference> cryptographicAnchorObjects;
    private TraitMap platformOwnership;
    private TraitMap manufacturingAssertions;
    @JsonDeserialize(using = DerStringDeserializer.class)
    private PlatformConfigurationV3 platformConfiguration;
    private TraitMap platformTraits;
    private String platformConfigUri;
    private String componentIdentifiersUri;
    private String platformPropertiesUri;
    private ExtensionInfo subjectAlternativeName;
    private ExtensionInfo authorityKeyIdentifier;
    private ExtensionInfo certificatePolicies;
    private ExtensionInfo keyUsage;
    private ExtensionInfo extendedKeyUsage;
    private ExtensionInfo targetingInformation;
    private ExtensionInfo subjectKeyIdentifier;
    private ExtensionInfo basicConstraints;
    private ExtensionInfo crlDistributionPoints;
    private ExtensionInfo authorityInfoAccess;
    @Singular
    private Map<String, ExtensionInfo> extraExtensions;

    /**
     * Creates a new PlatformCertificateInformationModel.
     * @param certSerialNumber the cert serial number
     * @param notBefore not before date
     * @param notAfter not after date
     * @param isDelta the is delta
     * @param holder the holder
     * @param issuer the issuer
     * @param subject the subject
     * @param tcgPlatformSpecification the TCG platform specification
     * @param tcgCredentialSpecification the TCG credential specification
     * @param tbbSecurityAssertions the TBB security assertions
     * @param tcpaSpecificationVersion the TCPA specification version
     * @param tpmManufacturer the TPM manufacturer
     * @param tpmModel the TPM model
     * @param tpmVersion the TPM version
     * @param tpmSpecification the TPM specification
     * @param tpmSecurityAssertions the TPM security assertions
     * @param tcgCredentialType the TCG credential type
     * @param previousPlatformCertificates the previous platform certificates
     * @param previousPlatformCertificateObjects the previous platform certificate objects
     * @param cryptographicAnchors the cryptographic anchors
     * @param cryptographicAnchorObjects the cryptographic anchor objects
     * @param platformOwnership the platform ownership
     * @param manufacturingAssertions the manufacturing assertions
     * @param platformConfiguration the platform configuration
     * @param platformTraits the platform traits
     * @param platformConfigUri the platform config URI
     * @param componentIdentifiersUri the component identifiers URI
     * @param platformPropertiesUri the platform properties URI
     * @param subjectAlternativeName the subject alternative name
     * @param authorityKeyIdentifier the authority key identifier
     * @param certificatePolicies the certificate policies
     * @param keyUsage the key usage
     * @param extendedKeyUsage the extended key usage
     * @param targetingInformation the targeting information
     * @param subjectKeyIdentifier the subject key identifier
     * @param basicConstraints the basic constraints
     * @param crlDistributionPoints the CRL distribution points
     * @param authorityInfoAccess the authority info access
     * @param extraExtensions the extra extensions
     */
    public PlatformCertificateInformationModel(
            BigInteger certSerialNumber,
            Date notBefore,
            Date notAfter,
            Boolean isDelta,
            HolderInfo holder,
            NameInfo issuer,
            SubjectInfo subject,
            TCGPlatformSpecification tcgPlatformSpecification,
            TCGSpecificationVersion tcgCredentialSpecification,
            TBBSecurityAssertions tbbSecurityAssertions,
            TCPASpecVersion tcpaSpecificationVersion,
            String tpmManufacturer,
            String tpmModel,
            String tpmVersion,
            TPMSpecification tpmSpecification,
            TPMSecurityAssertions tpmSecurityAssertions,
            TCGCredentialType tcgCredentialType,
            TraitMap previousPlatformCertificates,
            List<CertificateReference> previousPlatformCertificateObjects,
            TraitMap cryptographicAnchors,
            List<CertificateReference> cryptographicAnchorObjects,
            TraitMap platformOwnership,
            TraitMap manufacturingAssertions,
            PlatformConfigurationV3 platformConfiguration,
            TraitMap platformTraits,
            String platformConfigUri,
            String componentIdentifiersUri,
            String platformPropertiesUri,
            ExtensionInfo subjectAlternativeName,
            ExtensionInfo authorityKeyIdentifier,
            ExtensionInfo certificatePolicies,
            ExtensionInfo keyUsage,
            ExtensionInfo extendedKeyUsage,
            ExtensionInfo targetingInformation,
            ExtensionInfo subjectKeyIdentifier,
            ExtensionInfo basicConstraints,
            ExtensionInfo crlDistributionPoints,
            ExtensionInfo authorityInfoAccess,
            Map<String, ExtensionInfo> extraExtensions) {
        this.certSerialNumber = certSerialNumber;
        this.notBefore = notBefore;
        this.notAfter = notAfter;
        this.isDelta = isDelta;
        this.holder = holder;
        this.issuer = issuer;
        this.subject = subject;
        this.tcgPlatformSpecification = tcgPlatformSpecification;
        this.tcgCredentialSpecification = tcgCredentialSpecification;
        this.tbbSecurityAssertions = tbbSecurityAssertions;
        this.tcpaSpecificationVersion = tcpaSpecificationVersion;
        this.tpmManufacturer = tpmManufacturer;
        this.tpmModel = tpmModel;
        this.tpmVersion = tpmVersion;
        this.tpmSpecification = tpmSpecification;
        this.tpmSecurityAssertions = tpmSecurityAssertions;
        this.tcgCredentialType = tcgCredentialType;
        this.previousPlatformCertificates = previousPlatformCertificates;
        this.previousPlatformCertificateObjects = previousPlatformCertificateObjects;
        this.cryptographicAnchors = cryptographicAnchors;
        this.cryptographicAnchorObjects = cryptographicAnchorObjects;
        this.platformOwnership = platformOwnership;
        this.manufacturingAssertions = manufacturingAssertions;
        this.platformConfiguration = platformConfiguration;
        this.platformTraits = platformTraits;
        this.platformConfigUri = platformConfigUri;
        this.componentIdentifiersUri = componentIdentifiersUri;
        this.platformPropertiesUri = platformPropertiesUri;
        this.subjectAlternativeName = subjectAlternativeName;
        this.authorityKeyIdentifier = authorityKeyIdentifier;
        this.certificatePolicies = certificatePolicies;
        this.keyUsage = keyUsage;
        this.extendedKeyUsage = extendedKeyUsage;
        this.targetingInformation = targetingInformation;
        this.subjectKeyIdentifier = subjectKeyIdentifier;
        this.basicConstraints = basicConstraints;
        this.crlDistributionPoints = crlDistributionPoints;
        this.authorityInfoAccess = authorityInfoAccess;
        this.extraExtensions = extraExtensions;
    }

    /**
     * Creates a new PlatformCertificateInformationModel with no fields set. Use {@code builder()} to make one with values.
     */
    public PlatformCertificateInformationModel() {
    }

    /**
     * Describes the subject for display: the subject name of a public key certificate, or the holder of an attribute
     * certificate.
     * @return the description; {@code unknown} if there is neither
     */
    public String describeSubject() {
        if (subject != null) {
            return subject.describe();
        }
        if (holder != null) {
            return holder.describe();
        }
        return "unknown";
    }

    /**
     * Describes the issuer for display.
     * @return the issuer name; {@code unknown} if there is none
     */
    public String describeIssuer() {
        return issuer != null ? issuer.describe() : "unknown";
    }

    /**
     * Describes the TCG credential specification for display.
     * @return the specification version; {@code missing} if there is none
     */
    public String describeCredSpec() {
        return tcgCredentialSpecification != null ? tcgCredentialSpecification.describe() : "missing";
    }

    /**
     * The platform's identifying traits.
     * @return the traits, or null if there are none
     */
    public TraitMap getPlatformTraits() {
        return platformTraits == null || platformTraits.isEmpty() ? null : platformTraits;
    }

    /**
     * Sets the platform's identifying traits.
     * @param platformTraits the traits; null or empty clears them
     */
    public void setPlatformTraits(TraitMap platformTraits) {
        this.platformTraits = platformTraits == null || platformTraits.isEmpty() ? null : platformTraits;
    }

    /**
     * Applies the attributes of an attributes JSON file; attributes the file does not give are kept.
     * @param attr the attributes, possibly null
     */
    public void applyAttributes(AttributesJsonHelper attr) {
        if (attr == null) return;
        if (attr.tCGPlatformSpecification() != null) {
            this.tcgPlatformSpecification = attr.tCGPlatformSpecification();
        }
        if (attr.tCGCredentialSpecification() != null) {
            this.tcgCredentialSpecification = attr.tCGCredentialSpecification();
        }
        if (attr.tBBSecurityAssertions() != null) {
            this.tbbSecurityAssertions = attr.tBBSecurityAssertions();
        }
        if (attr.tCPASpecVersion() != null) {
            this.tcpaSpecificationVersion = attr.tCPASpecVersion();
        }
        if (attr.tPMManufacturer() != null) {
            this.tpmManufacturer = attr.tPMManufacturer().getString();
        }
        if (attr.tPMModel() != null) {
            this.tpmModel = attr.tPMModel().getString();
        }
        if (attr.tPMVersion() != null) {
            this.tpmVersion = attr.tPMVersion().getString();
        }
        if (attr.tPMSpecification() != null) {
            this.tpmSpecification = attr.tPMSpecification();
        }
        if (attr.tPMSecurityAssertions() != null) {
            this.tpmSecurityAssertions = attr.tPMSecurityAssertions();
        }
        if (attr.platformConfigUri() != null) {
            this.platformConfigUri = attr.platformConfigUri().getUniformResourceIdentifier().getString();
        }
        if (attr.previousPlatformCertificates() != null) {
            this.previousPlatformCertificates = TraitMap.getInstance(attr.previousPlatformCertificates());
            this.previousPlatformCertificateObjects =
                    ResolvedCertificateReferenceMap.referencesOf(attr.previousPlatformCertificates());
        }
        if (attr.cryptographicAnchors() != null) {
            this.cryptographicAnchors = TraitMap.getInstance(attr.cryptographicAnchors());
            this.cryptographicAnchorObjects =
                    ResolvedCertificateReferenceMap.referencesOf(attr.cryptographicAnchors());
        }
        if (attr.platformOwnership() != null) {
            this.platformOwnership = TraitMap.getInstance(attr.platformOwnership());
        }
        if (attr.manufacturingAssertions() != null) {
            this.manufacturingAssertions = TraitMap.getInstance(attr.manufacturingAssertions());
        }
    }

    /**
     * Applies a hardware manifest (components JSON file): the subject alternative name and the platform configuration.
     * @param hw the manifest, possibly null
     */
    public void applyHardwareManifest(HardwareManifestJsonHelper hw) {
        if (hw == null) {
            return;
        }
        applySubjectAlternativeName(hw);
        applyPlatformConfiguration(hw);
    }

    private void applySubjectAlternativeName(HardwareManifestJsonHelper hw) {
        if (hw.platformTraits() == null || hw.platformTraits().isEmpty()) {
            return;
        }
        this.platformTraits = hw.platformTraits();
    }

    /**
     * Applies the manifest's platform configuration. The v2 reading is used when it holds the same components as
     * the v3 reading, which is then only their legacy fields: it gives each field its own trait. A component that
     * carries traits of its own is read by v3 alone, since v2 ignores the traits.
     * @param hw the manifest
     */
    private void applyPlatformConfiguration(HardwareManifestJsonHelper hw) {
        Optional<PlatformConfigurationV3> v3 = Optional.ofNullable(hw.pcV3()).filter(PlatformConfigurationNormalizer::hasContent);
        Optional<PlatformConfigurationV2> v2 = Optional.ofNullable(hw.pcV2()).filter(PlatformConfigurationNormalizer::hasContent);
        if (v2.isPresent() && v3.filter(configuration -> !onlyLegacyFields(configuration, v2.get())).isEmpty()) {
            applyV2Config(v2.get());
        } else if (v3.isPresent()) {
            applyV3Config(v3.get());
            v2.ifPresentOrElse(this::applyV2Uris, () -> Optional.ofNullable(hw.pcV1()).ifPresent(this::applyV1Uris));
        } else {
            Optional.ofNullable(hw.pcV1()).filter(PlatformConfigurationNormalizer::hasContent).ifPresent(this::applyV1Config);
        }
    }

    /**
     * Whether a v3 reading holds only what the v2 reading of the same manifest holds: the same number of
     * components, each only its legacy fields.
     * @param v3 the v3 reading
     * @param v2 the v2 reading
     * @return true if the v2 reading loses nothing
     */
    private static boolean onlyLegacyFields(PlatformConfigurationV3 v3, PlatformConfigurationV2 v2) {
        List<TraitMap> components = Optional.ofNullable(v3.getPlatformComponents()).orElse(List.of());
        return components.size() == Optional.ofNullable(v2.getComponentIdentifiers()).map(List::size).orElse(0)
                && components.stream().allMatch(component -> {
                    List<Trait<?, ?>> traits = TraitCollection.from(component).stream().toList();
                    return traits.size() == 1 && traits.getFirst() instanceof ComponentIdentifierV11Trait;
                });
    }

    private Map<String, ExtensionInfo> ensureExtraExtensions() {
        if (this.extraExtensions == null) {
            this.extraExtensions = new HashMap<>();
        }
        return this.extraExtensions;
    }

    /**
     * Applies a version 1 platform configuration, keeping it in canonical form.
     * @param configuration the configuration
     */
    public void applyV1Config(PlatformConfiguration configuration) {
        this.platformConfiguration = PlatformConfigurationNormalizer.canonicalize(configuration);
        applyV1Uris(configuration);
    }

    private void applyV1Uris(PlatformConfiguration configuration) {
        if (configuration.getPlatformPropertiesUri() != null) {
            this.platformPropertiesUri = configuration.getPlatformPropertiesUri().getUniformResourceIdentifier().getString();
        }
    }

    /**
     * Applies a version 2 platform configuration, keeping it in canonical form.
     * @param configuration the configuration
     */
    public void applyV2Config(PlatformConfigurationV2 configuration) {
        this.platformConfiguration = PlatformConfigurationNormalizer.canonicalize(configuration);
        applyV2Uris(configuration);
    }

    private void applyV2Uris(PlatformConfigurationV2 configuration) {
        if (configuration.getComponentIdentifiersUri() != null) {
            this.componentIdentifiersUri = configuration.getComponentIdentifiersUri().getUniformResourceIdentifier().getString();
        }
        if (configuration.getPlatformPropertiesUri() != null) {
            this.platformPropertiesUri = configuration.getPlatformPropertiesUri().getUniformResourceIdentifier().getString();
        }
    }

    /**
     * Applies a version 3 platform configuration, keeping it in canonical form.
     * @param configuration the configuration
     */
    public void applyV3Config(PlatformConfigurationV3 configuration) {
        this.platformConfiguration = PlatformConfigurationNormalizer.canonicalize(configuration);
    }

    /**
     * The extensions the model holds, by OID: the known extensions first, then any others.
     * @return the extensions
     */
    @JsonIgnore
    public Map<String, ExtensionInfo> getExtensions() {
        Map<String, ExtensionInfo> extensions = new LinkedHashMap<>();
        addExtensionIfPresent(extensions, subjectAlternativeName);
        addExtensionIfPresent(extensions, authorityKeyIdentifier);
        addExtensionIfPresent(extensions, certificatePolicies);
        addExtensionIfPresent(extensions, keyUsage);
        addExtensionIfPresent(extensions, extendedKeyUsage);
        addExtensionIfPresent(extensions, targetingInformation);
        addExtensionIfPresent(extensions, subjectKeyIdentifier);
        addExtensionIfPresent(extensions, basicConstraints);
        addExtensionIfPresent(extensions, crlDistributionPoints);
        addExtensionIfPresent(extensions, authorityInfoAccess);
        if (extraExtensions != null) {
            extensions.putAll(extraExtensions);
        }
        return extensions.isEmpty() ? null : extensions;
    }

    /**
     * Replaces the extensions.
     * @param extensions the extensions by OID, possibly null
     */
    @JsonSetter("extensions")
    public void setExtensions(Map<String, ExtensionInfo> extensions) {
        this.subjectAlternativeName = null;
        this.authorityKeyIdentifier = null;
        this.certificatePolicies = null;
        this.keyUsage = null;
        this.extendedKeyUsage = null;
        this.targetingInformation = null;
        this.subjectKeyIdentifier = null;
        this.basicConstraints = null;
        this.crlDistributionPoints = null;
        this.authorityInfoAccess = null;
        this.extraExtensions = null;

        if (extensions == null || extensions.isEmpty()) {
            return;
        }
        extensions.values().forEach(this::putExtension);
    }

    /**
     * Sets one extension: a known extension in its own field, any other among the extra extensions.
     * @param extension the extension; ignored if it is null or has no OID
     */
    public void putExtension(ExtensionInfo extension) {
        if (extension == null || extension.oid() == null || extension.oid().isBlank()) {
            return;
        }

        switch (EnumWithStringValue.lookupValue(extension.oid(), ExtensionContext.class)) {
            case ExtensionContext.authorityInfoAccess -> authorityInfoAccess = extension;
            case ExtensionContext.authorityKeyIdentifier -> authorityKeyIdentifier = extension;
            case ExtensionContext.basicConstraints -> basicConstraints = extension;
            case ExtensionContext.certificatePolicies -> certificatePolicies = extension;
            case ExtensionContext.cRLDistributionPoints -> crlDistributionPoints = extension;
            case ExtensionContext.extendedKeyUsage -> extendedKeyUsage = extension;
            case ExtensionContext.keyUsage -> keyUsage = extension;
            case ExtensionContext.subjectAlternativeName -> subjectAlternativeName = extension;
            case ExtensionContext.subjectKeyIdentifier -> subjectKeyIdentifier = extension;
            case ExtensionContext.targetInformation -> targetingInformation = extension;
            default -> ensureExtraExtensions().put(extension.oid(), extension);
        }
    }

    /**
     * Load the model from JSON, from tbs.json, or create an empty model.
     * @param modelJson platform model JSON file, or null
     * @param envelopeModelJson platform model JSON recorded in an existing envelope, or null
     * @return the model
     */
    public static PlatformCertificateInformationModel loadOrCreate(File modelJson, String envelopeModelJson) {
        return Optional.ofNullable(modelJson)
                .filter(File::exists)
                .flatMap(file -> readModel(() -> ObjectMapperFactory.get().readValue(file, PlatformCertificateInformationModel.class),
                        "Could not load the platform model from " + file))
                .or(() -> Optional.ofNullable(envelopeModelJson)
                        .flatMap(json -> readModel(() -> ObjectMapperFactory.get().readValue(json, PlatformCertificateInformationModel.class),
                                "Could not read the platform model recorded in the TBS envelope")))
                .orElseGet(PlatformCertificateInformationModel::new);
    }

    /**
     * Convert the model into JSON.
     * @return this model as JSON, or null if it cannot be serialized
     */
    public String serializeOrNull() {
        try {
            return ObjectMapperFactory.get().writeValueAsString(this);
        } catch (Exception e) {
            log.warning("Could not serialize the platform model: " + e.getMessage());
            return null;
        }
    }

    private static Optional<PlatformCertificateInformationModel> readModel(Callable<PlatformCertificateInformationModel> reader, String failureMessage) {
        try {
            return Optional.ofNullable(reader.call());
        } catch (Exception e) {
            log.warning(failureMessage + ": " + e.getMessage());
            return Optional.empty();
        }
    }

    /**
     * Builds the information model of a platform certificate.
     * @param certificate the certificate, possibly null
     * @return the model; null for null
     */
    public static PlatformCertificateInformationModel from(PlatformCertificate certificate) {
        if (certificate == null) {
            return null;
        }

        PlatformCertificateInformationModel model = new PlatformCertificateInformationModel();
        model.setCertSerialNumber(certificate.serialNumber());
        model.setNotBefore(certificate.extractNotBefore());
        model.setNotAfter(certificate.extractNotAfter());
        model.setIsDelta(certificate.getCertType() == CertType.DELTA);
        model.setHolder(CertificateResolver.resolveHolder(certificate));
        model.setSubject(CertificateResolver.resolveSubject(certificate));
        model.setIssuer(CertificateResolver.resolveIssuer(certificate));
        model.setTcgPlatformSpecification(certificate.platformSpecification());
        model.setTcgCredentialSpecification(certificate.declaredSpecification());
        model.setTbbSecurityAssertions(Optional.ofNullable(certificate.attributeValue(
                        TCGObjectIdentifier.tcgAtTbbSecurityAssertions,
                        TBBSecurityAssertions::getInstance))
                .orElseGet(() -> certificate.attributeValue(
                        TCGObjectIdentifier.tcgAtTbbSecurityAssertionsV3,
                        TBBSecurityAssertions::getInstance)));
        model.setTcpaSpecificationVersion(certificate.attributeValue(
                TCGObjectIdentifier.tcgTcpaSpecVersion,
                TCPASpecVersion::getInstance));
        model.setTpmManufacturer(ASN1Utils.getStringOrDefault(certificate.attributeValue(
                TCGObjectIdentifier.tcgAtTpmManufacturer,
                ASN1Utils::getUTF8String), null));
        model.setTpmModel(ASN1Utils.getStringOrDefault(certificate.attributeValue(
                TCGObjectIdentifier.tcgAtTpmModel,
                ASN1Utils::getUTF8String), null));
        model.setTpmVersion(ASN1Utils.getStringOrDefault(certificate.attributeValue(
                TCGObjectIdentifier.tcgAtTpmVersion,
                ASN1Utils::getUTF8String), null));
        model.setTpmSpecification(certificate.attributeValue(
                TCGObjectIdentifier.tcgAtTpmSpecification,
                TPMSpecification::getInstance));
        model.setTpmSecurityAssertions(certificate.attributeValue(
                TCGObjectIdentifier.tcgAtTpmSecurityAssertions,
                TPMSecurityAssertions::getInstance));
        model.setTcgCredentialType(certificate.getTcgCredentialType());
        model.setPreviousPlatformCertificates(certificate.traitMap(TCGObjectIdentifier.tcgAtPreviousPlatformCertificates));
        model.setCryptographicAnchors(certificate.traitMap(TCGObjectIdentifier.tcgAtCryptographicAnchors));
        model.setPlatformOwnership(certificate.traitMap(TCGObjectIdentifier.tcgAtPlatformOwnership));
        model.setManufacturingAssertions(certificate.traitMap(TCGObjectIdentifier.tcgAtManufacturingAssertions));
        model.setPlatformConfiguration(certificate.canonicalizedPlatformConfigurationV3());
        model.setPlatformTraits(SubjectAlternativeNameHelper.extractPlatformTraits(
                certificate.subjectAlternativeNames(),
                certificate.resolvedSpecVersion()));
        if (certificate.platformConfigUri() != null) {
            model.setPlatformConfigUri(certificate.platformConfigUri().getUniformResourceIdentifier().getString());
        }

        Map<String, ExtensionInfo> extensions = ExtensionInfo.extractExtensionInfo(certificate.extractExtensions());
        if (!extensions.isEmpty()) {
            model.setExtensions(extensions);
        }
        return model;
    }

    private static void addExtensionIfPresent(Map<String, ExtensionInfo> extensions, ExtensionInfo extension) {
        if (extension != null && extension.oid() != null && !extension.oid().isBlank()) {
            extensions.put(extension.oid(), extension);
        }
    }
}
