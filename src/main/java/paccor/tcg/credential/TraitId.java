package paccor.tcg.credential;

import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * Registries of trait types by trait ID, trait category, and JSON alias.
 */
public class TraitId {

    /**
     * Not instantiated: the class has only static members.
     */
    private TraitId() {
    }

    /**
     * A trait class and the factory that creates it from ASN.1, JSON, or an existing trait.
     * @param type trait class
     * @param factory the class's {@code getInstance(Object)}
     * @param <T> trait type
     */
    private record TraitKind<T extends Trait<?, ?>>(Class<T> type, Function<Object, T> factory) {
    }

    private static final TraitKind<ASN1ObjectTrait> ASN1_OBJECT = kind(ASN1ObjectTrait.class, ASN1ObjectTrait::getInstance);
    private static final TraitKind<BooleanTrait> BOOLEAN = kind(BooleanTrait.class, BooleanTrait::getInstance);
    private static final TraitKind<CertificateIdentifierTrait> CERTIFICATE_IDENTIFIER = kind(CertificateIdentifierTrait.class, CertificateIdentifierTrait::getInstance);
    private static final TraitKind<CommonCriteriaTrait> COMMON_CRITERIA = kind(CommonCriteriaTrait.class, CommonCriteriaTrait::getInstance);
    private static final TraitKind<ComponentClassTrait> COMPONENT_CLASS = kind(ComponentClassTrait.class, ComponentClassTrait::getInstance);
    private static final TraitKind<ComponentIdentifierV11Trait> COMPONENT_IDENTIFIER_V11 = kind(ComponentIdentifierV11Trait.class, ComponentIdentifierV11Trait::getInstance);
    private static final TraitKind<FIPSLevelTrait> FIPS_LEVEL = kind(FIPSLevelTrait.class, FIPSLevelTrait::getInstance);
    private static final TraitKind<ISO9000Trait> ISO9000 = kind(ISO9000Trait.class, ISO9000Trait::getInstance);
    private static final TraitKind<NetworkMACTrait> NETWORK_MAC = kind(NetworkMACTrait.class, NetworkMACTrait::getInstance);
    private static final TraitKind<OIDTrait> OID = kind(OIDTrait.class, OIDTrait::getInstance);
    private static final TraitKind<PENTrait> PEN = kind(PENTrait.class, PENTrait::getInstance);
    private static final TraitKind<PlatformFirmwareCapabilitiesTrait> PLATFORM_FIRMWARE_CAPABILITIES = kind(PlatformFirmwareCapabilitiesTrait.class, PlatformFirmwareCapabilitiesTrait::getInstance);
    private static final TraitKind<PlatformFirmwareSignatureVerificationTrait> PLATFORM_FIRMWARE_SIGNATURE_VERIFICATION = kind(PlatformFirmwareSignatureVerificationTrait.class, PlatformFirmwareSignatureVerificationTrait::getInstance);
    private static final TraitKind<PlatformFirmwareUpdateComplianceTrait> PLATFORM_FIRMWARE_UPDATE_COMPLIANCE = kind(PlatformFirmwareUpdateComplianceTrait.class, PlatformFirmwareUpdateComplianceTrait::getInstance);
    private static final TraitKind<PlatformHardwareCapabilitiesTrait> PLATFORM_HARDWARE_CAPABILITIES = kind(PlatformHardwareCapabilitiesTrait.class, PlatformHardwareCapabilitiesTrait::getInstance);
    private static final TraitKind<RTMTrait> RTM = kind(RTMTrait.class, RTMTrait::getInstance);
    private static final TraitKind<StatusTrait> STATUS = kind(StatusTrait.class, StatusTrait::getInstance);
    private static final TraitKind<URITrait> URI = kind(URITrait.class, URITrait::getInstance);
    private static final TraitKind<UTF8StringTrait> UTF8_STRING = kind(UTF8StringTrait.class, UTF8StringTrait::getInstance);
    private static final TraitKind<IA5StringTrait> IA5_STRING = kind(IA5StringTrait.class, IA5StringTrait::getInstance);
    private static final TraitKind<PEMCertStringTrait> PEM_CERT_STRING = kind(PEMCertStringTrait.class, PEMCertStringTrait::getInstance);
    private static final TraitKind<PublicKeyTrait> PUBLIC_KEY = kind(PublicKeyTrait.class, PublicKeyTrait::getInstance);
    private static final TraitKind<EntityGeoLocationTrait> ENTITY_GEO_LOCATION = kind(EntityGeoLocationTrait.class, EntityGeoLocationTrait::getInstance);
    private static final TraitKind<CountryOfOriginTrait> COUNTRY_OF_ORIGIN = kind(CountryOfOriginTrait.class, CountryOfOriginTrait::getInstance);

    /**
     * Trait types indexed by Trait ID OID
     */
    private static final Map<ASN1ObjectIdentifier, TraitKind<?>> ID_REGISTRY = Map.ofEntries(
            Map.entry(TCGObjectIdentifier.tcgTrIdBoolean, BOOLEAN),
            Map.entry(TCGObjectIdentifier.tcgTrIdCertificateIdentifier, CERTIFICATE_IDENTIFIER),
            Map.entry(TCGObjectIdentifier.tcgTrIdCommonCriteria, COMMON_CRITERIA),
            Map.entry(TCGObjectIdentifier.tcgTrIdComponentClass, COMPONENT_CLASS),
            Map.entry(TCGObjectIdentifier.tcgTrIdComponentIdentifierV11, COMPONENT_IDENTIFIER_V11),
            Map.entry(TCGObjectIdentifier.tcgTrIdFipsLevel, FIPS_LEVEL),
            Map.entry(TCGObjectIdentifier.tcgTrIdIso9000Level, ISO9000),
            Map.entry(TCGObjectIdentifier.tcgTrIdNetworkMac, NETWORK_MAC),
            Map.entry(TCGObjectIdentifier.tcgTrIdOid, OID),
            Map.entry(TCGObjectIdentifier.tcgTrIdPen, PEN),
            Map.entry(TCGObjectIdentifier.tcgTrIdPlatformFirmwareCapabilities, PLATFORM_FIRMWARE_CAPABILITIES),
            Map.entry(TCGObjectIdentifier.tcgTrIdPlatformFirmwareSignatureVerification, PLATFORM_FIRMWARE_SIGNATURE_VERIFICATION),
            Map.entry(TCGObjectIdentifier.tcgTrIdPlatformFirmwareUpdateCompliance, PLATFORM_FIRMWARE_UPDATE_COMPLIANCE),
            Map.entry(TCGObjectIdentifier.tcgTrIdPlatformHardwareCapabilities, PLATFORM_HARDWARE_CAPABILITIES),
            Map.entry(TCGObjectIdentifier.tcgTrIdRtm, RTM),
            Map.entry(TCGObjectIdentifier.tcgTrIdStatus, STATUS),
            Map.entry(TCGObjectIdentifier.tcgTrIdUri, URI),
            Map.entry(TCGObjectIdentifier.tcgTrIdUtf8String, UTF8_STRING),
            Map.entry(TCGObjectIdentifier.tcgTrIdIa5String, IA5_STRING),
            Map.entry(TCGObjectIdentifier.tcgTrIdPemCertString, PEM_CERT_STRING),
            Map.entry(TCGObjectIdentifier.tcgTrIdPublicKey, PUBLIC_KEY),
            Map.entry(TCGObjectIdentifier.tcgTrIdEntGeoLocation, ENTITY_GEO_LOCATION),
            Map.entry(TCGObjectIdentifier.tcgTrIdCountryOfOrigin, COUNTRY_OF_ORIGIN));

    private static final Map<ASN1ObjectIdentifier, TraitKind<?>> CAT_REGISTRY = Map.ofEntries(
            Map.entry(TCGObjectIdentifier.tcgTrCatPlatformManufacturer, UTF8_STRING),
            Map.entry(TCGObjectIdentifier.tcgTrCatPlatformModel, UTF8_STRING),
            Map.entry(TCGObjectIdentifier.tcgTrCatPlatformVersion, UTF8_STRING),
            Map.entry(TCGObjectIdentifier.tcgTrCatPlatformSerial, UTF8_STRING),
            Map.entry(TCGObjectIdentifier.tcgTrCatPlatformManufactureridentifier, PEN),
            Map.entry(TCGObjectIdentifier.tcgTrCatPlatformOwnership, UTF8_STRING),
            Map.entry(TCGObjectIdentifier.tcgTrCatComponentClass, COMPONENT_CLASS),
            Map.entry(TCGObjectIdentifier.tcgTrCatComponentManufacturer, UTF8_STRING),
            Map.entry(TCGObjectIdentifier.tcgTrCatComponentModel, UTF8_STRING),
            Map.entry(TCGObjectIdentifier.tcgTrCatComponentSerial, UTF8_STRING),
            Map.entry(TCGObjectIdentifier.tcgTrCatComponentStatus, STATUS),
            Map.entry(TCGObjectIdentifier.tcgTrCatComponentLocation, UTF8_STRING),
            Map.entry(TCGObjectIdentifier.tcgTrCatComponentRevision, UTF8_STRING),
            Map.entry(TCGObjectIdentifier.tcgTrCatComponentFieldReplaceable, BOOLEAN),
            Map.entry(TCGObjectIdentifier.tcgTrCatEkCertificate, CERTIFICATE_IDENTIFIER),
            Map.entry(TCGObjectIdentifier.tcgTrCatIakCertificate, CERTIFICATE_IDENTIFIER),
            Map.entry(TCGObjectIdentifier.tcgTrCatIdevidCertificate, CERTIFICATE_IDENTIFIER),
            Map.entry(TCGObjectIdentifier.tcgTrCatDiceCertificate, CERTIFICATE_IDENTIFIER),
            Map.entry(TCGObjectIdentifier.tcgTrCatSpdmCertificate, CERTIFICATE_IDENTIFIER),
            Map.entry(TCGObjectIdentifier.tcgTrCatPemCertificate, CERTIFICATE_IDENTIFIER),
            Map.entry(TCGObjectIdentifier.tcgTrCatPlatformCertificate, CERTIFICATE_IDENTIFIER),
            Map.entry(TCGObjectIdentifier.tcgTrCatDeltaPlatformCertificate, CERTIFICATE_IDENTIFIER),
            Map.entry(TCGObjectIdentifier.tcgTrCatRebasePlatformCertificate, CERTIFICATE_IDENTIFIER),
            Map.entry(TCGObjectIdentifier.tcgTrCatGenericCertificate, CERTIFICATE_IDENTIFIER),
            Map.entry(TCGObjectIdentifier.tcgTrCatCommonCriteria, COMMON_CRITERIA),
            Map.entry(TCGObjectIdentifier.tcgTrCatComponentIdentifierV11, COMPONENT_IDENTIFIER_V11),
            Map.entry(TCGObjectIdentifier.tcgTrCatFipsLevel, FIPS_LEVEL),
            Map.entry(TCGObjectIdentifier.tcgTrCatIso9000, ISO9000),
            Map.entry(TCGObjectIdentifier.tcgTrCatNetworkMac, NETWORK_MAC),
            Map.entry(TCGObjectIdentifier.tcgTrCatOid, OID),
            Map.entry(TCGObjectIdentifier.tcgTrCatPen, PEN),
            Map.entry(TCGObjectIdentifier.tcgTrCatPlatformFirmwareCapabilities, PLATFORM_FIRMWARE_CAPABILITIES),
            Map.entry(TCGObjectIdentifier.tcgTrCatPlatformFirmwareSignatureVerification, PLATFORM_FIRMWARE_SIGNATURE_VERIFICATION),
            Map.entry(TCGObjectIdentifier.tcgTrCatPlatformFirmwareUpdateCompliance, PLATFORM_FIRMWARE_UPDATE_COMPLIANCE),
            Map.entry(TCGObjectIdentifier.tcgTrCatPlatformHardwareCapabilities, PLATFORM_HARDWARE_CAPABILITIES),
            Map.entry(TCGObjectIdentifier.tcgTrCatRtm, RTM),
            Map.entry(TCGObjectIdentifier.tcgTrCatPublicKey, PUBLIC_KEY),
            Map.entry(TCGObjectIdentifier.tcgTrCatComponentPartNumber, UTF8_STRING),
            Map.entry(TCGObjectIdentifier.tcgTrCatEntGeoLocation, ENTITY_GEO_LOCATION),
            Map.entry(TCGObjectIdentifier.tcgTrCatCountryOfOrigin, COUNTRY_OF_ORIGIN));

    /**
     * Trait types indexed by Trait Value alias
     */
    private static final Map<String, TraitKind<?>> ALIAS_REGISTRY = Map.<String, TraitKind<?>>ofEntries(
            Map.entry("asn1", ASN1_OBJECT),
            Map.entry("asn1ObjectTrait", ASN1_OBJECT),
            Map.entry("bool", BOOLEAN),
            Map.entry("boolean", BOOLEAN),
            Map.entry("booleanTrait", BOOLEAN),
            Map.entry("booleanValue", BOOLEAN),
            Map.entry("certificateIdentifier", CERTIFICATE_IDENTIFIER),
            Map.entry("certificateIdentifierTrait", CERTIFICATE_IDENTIFIER),
            Map.entry("commonCriteria", COMMON_CRITERIA),
            Map.entry("commonCriteriaTrait", COMMON_CRITERIA),
            Map.entry("componentClass", COMPONENT_CLASS),
            Map.entry("componentClassTrait", COMPONENT_CLASS),
            Map.entry("componentClassValue", COMPONENT_CLASS),
            Map.entry("componentIdentifierV11", COMPONENT_IDENTIFIER_V11),
            Map.entry("componentIdentifierV11Trait", COMPONENT_IDENTIFIER_V11),
            Map.entry("fipsLevel", FIPS_LEVEL),
            Map.entry("fipsLevelTrait", FIPS_LEVEL),
            Map.entry("iso9000", ISO9000),
            Map.entry("iso9000Trait", ISO9000),
            Map.entry("networkMAC", NETWORK_MAC),
            Map.entry("networkMACTrait", NETWORK_MAC),
            Map.entry("oid", OID),
            Map.entry("oidTrait", OID),
            Map.entry("pen", PEN),
            Map.entry("penTrait", PEN),
            Map.entry("platformFirmwareCapabilities", PLATFORM_FIRMWARE_CAPABILITIES),
            Map.entry("platformFirmwareCapabilitiesTrait", PLATFORM_FIRMWARE_CAPABILITIES),
            Map.entry("platformFirmwareSignatureVerification", PLATFORM_FIRMWARE_SIGNATURE_VERIFICATION),
            Map.entry("platformFirmwareSignatureVerificationTrait", PLATFORM_FIRMWARE_SIGNATURE_VERIFICATION),
            Map.entry("platformFirmwareUpdateCompliance", PLATFORM_FIRMWARE_UPDATE_COMPLIANCE),
            Map.entry("platformFirmwareUpdateComplianceTrait", PLATFORM_FIRMWARE_UPDATE_COMPLIANCE),
            Map.entry("platformHardwareCapabilities", PLATFORM_HARDWARE_CAPABILITIES),
            Map.entry("platformHardwareCapabilitiesTrait", PLATFORM_HARDWARE_CAPABILITIES),
            Map.entry("rTM", RTM),
            Map.entry("rTMTrait", RTM),
            Map.entry("rTMTypes", RTM),
            Map.entry("attributeStatus", STATUS),
            Map.entry("status", STATUS),
            Map.entry("statusTrait", STATUS),
            Map.entry("uri", URI),
            Map.entry("uriReference", URI),
            Map.entry("uriTrait", URI),
            Map.entry("utf8", UTF8_STRING),
            Map.entry("utf8String", UTF8_STRING),
            Map.entry("utf8StringTrait", UTF8_STRING),
            Map.entry("ia5", IA5_STRING),
            Map.entry("ia5String", IA5_STRING),
            Map.entry("ia5StringTrait", IA5_STRING),
            Map.entry("pem", PEM_CERT_STRING),
            Map.entry("pemTrait", PEM_CERT_STRING),
            Map.entry("publicKey", PUBLIC_KEY),
            Map.entry("publicKeyTrait", PUBLIC_KEY),
            Map.entry("entGeoLocation", ENTITY_GEO_LOCATION),
            Map.entry("entGeoLocationTrait", ENTITY_GEO_LOCATION),
            Map.entry("countryOfOrigin", COUNTRY_OF_ORIGIN),
            Map.entry("countryOfOriginTrait", COUNTRY_OF_ORIGIN));

    /**
     * Every registered trait type by class, for {@link Trait#getInstance(Object, Class)}.
     */
    private static final Map<Class<?>, TraitKind<?>> KINDS_BY_CLASS = Stream.of(
                    Stream.of(ASN1_OBJECT),
                    ID_REGISTRY.values().stream(),
                    CAT_REGISTRY.values().stream(),
                    ALIAS_REGISTRY.values().stream())
            .flatMap(kinds -> kinds)
            .distinct()
            .collect(Collectors.toUnmodifiableMap(TraitKind::type, Function.identity()));

    private static <T extends Trait<?, ?>> TraitKind<T> kind(Class<T> type, Function<Object, T> factory) {
        return new TraitKind<>(type, factory);
    }

    /**
     * The trait class for a traitId.
     * @param oid the traitId
     * @return the class; ASN1ObjectTrait when the traitId is not registered
     */
    public static Class<? extends Trait<?, ?>> getTraitClassForId(ASN1ObjectIdentifier oid) {
        return ID_REGISTRY.getOrDefault(oid, ASN1_OBJECT).type();
    }

    /**
     * The trait class for a traitId.
     * @param oid the traitId, in dotted form
     * @return the class; ASN1ObjectTrait when the traitId is not registered
     */
    public static Class<? extends Trait<?, ?>> getTraitClassForId(String oid) {
        return getTraitClassForId(new ASN1ObjectIdentifier(oid));
    }

    /**
     * The trait class for a traitCategory.
     * @param oid the traitCategory
     * @return the class; ASN1ObjectTrait when the category is not registered
     */
    public static Class<? extends Trait<?, ?>> getTraitClassForCategory(ASN1ObjectIdentifier oid) {
        return CAT_REGISTRY.getOrDefault(oid, ASN1_OBJECT).type();
    }

    /**
     * The trait class for a traitCategory.
     * @param oid the traitCategory, in dotted form
     * @return the class; ASN1ObjectTrait when the category is not registered
     */
    public static Class<? extends Trait<?, ?>> getTraitClassForCategory(String oid) {
        return getTraitClassForCategory(new ASN1ObjectIdentifier(oid));
    }

    /**
     * The registered traitIds.
     * @return the traitIds
     */
    public static Set<ASN1ObjectIdentifier> getRegisteredIds() {
        return ID_REGISTRY.keySet();
    }

    /**
     * The JSON property names a trait's value may be given under instead of {@code traitValue}.
     * @return the aliases
     */
    public static Set<String> getRegisteredAliases() {
        return ALIAS_REGISTRY.keySet();
    }

    /**
     * The trait class whose value a JSON alias names.
     * @param alias the alias, possibly null
     * @return the class, or null if the alias is not registered
     */
    public static Class<? extends Trait<?, ?>> getTraitClassByAlias(String alias) {
        return Optional.ofNullable(alias)
                .map(ALIAS_REGISTRY::get)
                .<Class<? extends Trait<?, ?>>>map(TraitKind::type)
                .orElse(null);
    }

    /**
     * The factory of a trait class.
     * @param type a registered trait class
     * @return the factory that creates that trait, if the class is registered
     */
    public static Optional<Function<Object, ? extends Trait<?, ?>>> factoryFor(Class<?> type) {
        return Optional.ofNullable(type)
                .map(KINDS_BY_CLASS::get)
                .map(TraitKind::factory);
    }
}
