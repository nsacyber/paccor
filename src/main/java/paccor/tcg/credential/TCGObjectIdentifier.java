package paccor.tcg.credential;

import java.util.Map;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.Extension;

/**
 * TCG object identifiers, each declared with its readable name. The names are read through {@link OidNames}.
 * <p>
 * Static fields initialize in declaration order: {@code NAMES} must stay first and {@code NAMES_BY_OID} last.
 */
public class TCGObjectIdentifier {
    private static final OidNameRegistrar NAMES = new OidNameRegistrar();

    // TCG Root OID
    public static final ASN1ObjectIdentifier tcg = NAMES.root("tcg", "2.23.133");

    // TCG OIDs
    public static final ASN1ObjectIdentifier tcgTcpaSpecVersion = NAMES.branch(tcg, "tcgTcpaSpecVersion", "1");
    public static final ASN1ObjectIdentifier tcgAttribute = NAMES.branch(tcg, "tcgAttribute", "2");
    public static final ASN1ObjectIdentifier tcgProtocol = NAMES.branch(tcg, "tcgProtocol", "3");
    public static final ASN1ObjectIdentifier tcgAlgorithm = NAMES.branch(tcg, "tcgAlgorithm", "4");
    public static final ASN1ObjectIdentifier tcgPlatformClass = NAMES.branch(tcg, "tcgPlatformClass", "5");
    public static final ASN1ObjectIdentifier tcgCe = NAMES.branch(tcg, "tcgCe", "6");
    public static final ASN1ObjectIdentifier tcgKp = NAMES.branch(tcg, "tcgKp", "8");
    public static final ASN1ObjectIdentifier tcgTpma = NAMES.branch(tcg, "tcgTpma", "10");
    public static final ASN1ObjectIdentifier tcgCa = NAMES.branch(tcg, "tcgCa", "11");
    public static final ASN1ObjectIdentifier tcgTnc = NAMES.branch(tcg, "tcgTnc", "16");
    public static final ASN1ObjectIdentifier tcgAddress = NAMES.branch(tcg, "tcgAddress", "17");
    public static final ASN1ObjectIdentifier tcgRegistry = NAMES.branch(tcg, "tcgRegistry", "18");
    public static final ASN1ObjectIdentifier tcgTraits = NAMES.branch(tcg, "tcgTraits", "19");

    // TCG Attribute OIDs
    public static final ASN1ObjectIdentifier tcgAtTpmManufacturer = NAMES.branch(tcgAttribute, "tcgAtTpmManufacturer", "1");
    public static final ASN1ObjectIdentifier tcgAtTpmModel = NAMES.branch(tcgAttribute, "tcgAtTpmModel", "2");
    public static final ASN1ObjectIdentifier tcgAtTpmVersion = NAMES.branch(tcgAttribute, "tcgAtTpmVersion", "3");
    public static final ASN1ObjectIdentifier tcgAtSecurityQualities = NAMES.branch(tcgAttribute, "tcgAtSecurityQualities", "10");
    public static final ASN1ObjectIdentifier tcgAtTpmProtectionProfile = NAMES.branch(tcgAttribute, "tcgAtTpmProtectionProfile", "11");
    public static final ASN1ObjectIdentifier tcgAtTpmSecurityTarget = NAMES.branch(tcgAttribute, "tcgAtTpmSecurityTarget", "12");
    public static final ASN1ObjectIdentifier tcgAtTbbProtectionProfile = NAMES.branch(tcgAttribute, "tcgAtTbbProtectionProfile", "13");
    public static final ASN1ObjectIdentifier tcgAtTbbSecurityTarget = NAMES.branch(tcgAttribute, "tcgAtTbbSecurityTarget", "14");
    public static final ASN1ObjectIdentifier tcgAtTpmIdLabel = NAMES.branch(tcgAttribute, "tcgAtTpmIdLabel", "15");
    public static final ASN1ObjectIdentifier tcgAtTpmSpecification = NAMES.branch(tcgAttribute, "tcgAtTpmSpecification", "16");
    public static final ASN1ObjectIdentifier tcgAtTcgPlatformSpecification = NAMES.branch(tcgAttribute, "tcgAtTcgPlatformSpecification", "17");
    public static final ASN1ObjectIdentifier tcgAtTpmSecurityAssertions = NAMES.branch(tcgAttribute, "tcgAtTpmSecurityAssertions", "18");
    public static final ASN1ObjectIdentifier tcgAtTbbSecurityAssertions = NAMES.branch(tcgAttribute, "tcgAtTbbSecurityAssertions", "19");
    public static final ASN1ObjectIdentifier tcgAtTcgCredentialSpecification = NAMES.branch(tcgAttribute, "tcgAtTcgCredentialSpecification", "23");
    public static final ASN1ObjectIdentifier tcgAtTcgCredentialType = NAMES.branch(tcgAttribute, "tcgAtTcgCredentialType", "25");
    public static final ASN1ObjectIdentifier tcgAtPreviousPlatformCertificates = NAMES.branch(tcgAttribute, "tcgAtPreviousPlatformCertificates", "26");
    public static final ASN1ObjectIdentifier tcgAtTbbSecurityAssertionsV3 = NAMES.branch(tcgAttribute, "tcgAtTbbSecurityAssertionsV3", "27");
    public static final ASN1ObjectIdentifier tcgAtCryptographicAnchors = NAMES.branch(tcgAttribute, "tcgAtCryptographicAnchors", "28");
    public static final ASN1ObjectIdentifier tcgAtPlatformOwnership = NAMES.branch(tcgAttribute, "tcgAtPlatformOwnership", "29");
    public static final ASN1ObjectIdentifier tcgAtManufacturingAssertions = NAMES.branch(tcgAttribute, "tcgAtManufacturingAssertions", "30");

    // TCG Protocol OIDs
    public static final ASN1ObjectIdentifier tcgPrtTpmIdProtocol = NAMES.branch(tcgProtocol, "tcgPrtTpmIdProtocol", "1");

    // TCG Algorithm OIDs
    public static final ASN1ObjectIdentifier tcgAlgorithmNull = NAMES.branch(tcgAlgorithm, "tcgAlgorithmNull", "1");

    // TCG Platform Class Common OIDs
    public static final ASN1ObjectIdentifier tcgCommon = NAMES.branch(tcgPlatformClass, "tcgCommon", "1");
    public static final ASN1ObjectIdentifier tcgDice = NAMES.branch(tcgPlatformClass, "tcgDice", "4");

    // TCG Common Attribute OIDs
    public static final ASN1ObjectIdentifier tcgAtPlatformManufacturerStr = NAMES.branch(tcgCommon, "tcgAtPlatformManufacturerStr", "1");
    public static final ASN1ObjectIdentifier tcgAtPlatformManufacturerId = NAMES.branch(tcgCommon, "tcgAtPlatformManufacturerId", "2");
    public static final ASN1ObjectIdentifier tcgAtPlatformConfigUri = NAMES.branch(tcgCommon, "tcgAtPlatformConfigUri", "3");
    public static final ASN1ObjectIdentifier tcgAtPlatformModel = NAMES.branch(tcgCommon, "tcgAtPlatformModel", "4");
    public static final ASN1ObjectIdentifier tcgAtPlatformVersion = NAMES.branch(tcgCommon, "tcgAtPlatformVersion", "5");
    public static final ASN1ObjectIdentifier tcgAtPlatformSerial = NAMES.branch(tcgCommon, "tcgAtPlatformSerial", "6");
    public static final ASN1ObjectIdentifier tcgAtPlatformConfiguration = NAMES.branch(tcgCommon, "tcgAtPlatformConfiguration", "7");
    public static final ASN1ObjectIdentifier tcgAtPlatformIdentifier = NAMES.branch(tcgCommon, "tcgAtPlatformIdentifier", "8");

    // TCG Platform Configuration OIDs
    public static final ASN1ObjectIdentifier tcgAtPlatformConfigurationV1 = NAMES.branch(tcgAtPlatformConfiguration, "tcgAtPlatformConfigurationV1", "1");
    public static final ASN1ObjectIdentifier tcgAtPlatformConfigurationV2 = NAMES.branch(tcgAtPlatformConfiguration, "tcgAtPlatformConfigurationV2", "2");
    public static final ASN1ObjectIdentifier tcgAtPlatformConfigurationV3 = NAMES.branch(tcgAtPlatformConfiguration, "tcgAtPlatformConfigurationV3", "3");

    // TCG DICE OIDs
    public static final ASN1ObjectIdentifier tcgDiceTcbInfo = NAMES.branch(tcgDice, "tcgDiceTcbInfo", "1");
    public static final ASN1ObjectIdentifier tcgDiceEndorsementManifest = NAMES.branch(tcgDice, "tcgDiceEndorsementManifest", "2");
    public static final ASN1ObjectIdentifier tcgDiceEndorsementManifestUri = NAMES.branch(tcgDice, "tcgDiceEndorsementManifestUri", "3");
    public static final ASN1ObjectIdentifier tcgDiceUeid = NAMES.branch(tcgDice, "tcgDiceUeid", "4");
    public static final ASN1ObjectIdentifier tcgDiceMultiTcbInfo = NAMES.branch(tcgDice, "tcgDiceMultiTcbInfo", "5");
    public static final ASN1ObjectIdentifier tcgDiceUccsEvidence = NAMES.branch(tcgDice, "tcgDiceUccsEvidence", "6");
    public static final ASN1ObjectIdentifier tcgDiceManifestEvidence = NAMES.branch(tcgDice, "tcgDiceManifestEvidence", "7");
    public static final ASN1ObjectIdentifier tcgDiceKp = NAMES.branch(tcgDice, "tcgDiceKp", "100");

    // TCG DICE Key Purpose OIDs
    public static final ASN1ObjectIdentifier tcgDiceKpIdentityInit = NAMES.branch(tcgDiceKp, "tcgDiceKpIdentityInit", "6");
    public static final ASN1ObjectIdentifier tcgDiceKpIdentityLoc = NAMES.branch(tcgDiceKp, "tcgDiceKpIdentityLoc", "7");
    public static final ASN1ObjectIdentifier tcgDiceKpAttestInit = NAMES.branch(tcgDiceKp, "tcgDiceKpAttestInit", "8");
    public static final ASN1ObjectIdentifier tcgDiceKpAttestLoc = NAMES.branch(tcgDiceKp, "tcgDiceKpAttestLoc", "9");
    public static final ASN1ObjectIdentifier tcgDiceKpAssertInit = NAMES.branch(tcgDiceKp, "tcgDiceKpAssertInit", "10");
    public static final ASN1ObjectIdentifier tcgDiceKpAssertLoc = NAMES.branch(tcgDiceKp, "tcgDiceKpAssertLoc", "11");
    public static final ASN1ObjectIdentifier tcgDiceKpEca = NAMES.branch(tcgDiceKp, "tcgDiceKpEca", "12");

    // TCG Certificate Extension OIDs
    public static final ASN1ObjectIdentifier tcgCeSkae = NAMES.branch(tcgCe, "tcgCeSkae", "1");
    public static final ASN1ObjectIdentifier tcgCeRelevantCredentials = NAMES.branch(tcgCe, "tcgCeRelevantCredentials", "2");
    public static final ASN1ObjectIdentifier tcgCeRelevantManifests = NAMES.branch(tcgCe, "tcgCeRelevantManifests", "3");
    public static final ASN1ObjectIdentifier tcgCeVirtualPlatformAttestationService = NAMES.branch(tcgCe, "tcgCeVirtualPlatformAttestationService", "4");
    public static final ASN1ObjectIdentifier tcgCeMigrationControllerAttestationService = NAMES.branch(tcgCe, "tcgCeMigrationControllerAttestationService", "5");
    public static final ASN1ObjectIdentifier tcgCeMigrationControllerRegistrationService = NAMES.branch(tcgCe, "tcgCeMigrationControllerRegistrationService", "6");
    public static final ASN1ObjectIdentifier tcgCeVirtualPlatformBackupService = NAMES.branch(tcgCe, "tcgCeVirtualPlatformBackupService", "7");

    // TCG Subject Key Attestation Evidence OIDs
    public static final ASN1ObjectIdentifier tcgCeSkaeSubjectKeyAttestationEvidence = NAMES.branch(tcgCeSkae, "tcgCeSkaeSubjectKeyAttestationEvidence", "1");
    public static final ASN1ObjectIdentifier tcgCeSkaeCaVerifiedTpmKey = NAMES.branch(tcgCeSkae, "tcgCeSkaeCaVerifiedTpmKey", "2");

    // TCG Key Purpose OIDs
    public static final ASN1ObjectIdentifier tcgKpEkCertificate = NAMES.branch(tcgKp, "tcgKpEkCertificate", "1");
    public static final ASN1ObjectIdentifier tcgKpPlatformAttributeCertificate = NAMES.branch(tcgKp, "tcgKpPlatformAttributeCertificate", "2");
    public static final ASN1ObjectIdentifier tcgKpAikCertificate = NAMES.branch(tcgKp, "tcgKpAikCertificate", "3");
    public static final ASN1ObjectIdentifier tcgKpPlatformKeyCertificate = NAMES.branch(tcgKp, "tcgKpPlatformKeyCertificate", "4");
    public static final ASN1ObjectIdentifier tcgKpDeltaPlatformAttributeCertificate = NAMES.branch(tcgKp, "tcgKpDeltaPlatformAttributeCertificate", "5");
    public static final ASN1ObjectIdentifier tcgKpDeltaPlatformKeyCertificate = NAMES.branch(tcgKp, "tcgKpDeltaPlatformKeyCertificate", "6");
    public static final ASN1ObjectIdentifier tcgKpAdditionalPlatformAttributeCertificate = NAMES.branch(tcgKp, "tcgKpAdditionalPlatformAttributeCertificate", "7");
    public static final ASN1ObjectIdentifier tcgKpAdditionalPlatformKeyCertificate = NAMES.branch(tcgKp, "tcgKpAdditionalPlatformKeyCertificate", "8");

    // TCG TPMA OIDs
    public static final ASN1ObjectIdentifier tcgTpmaX509 = NAMES.branch(tcgTpma, "tcgTpmaX509", "1");

    // TCG TPMA X509 OIDs
    public static final ASN1ObjectIdentifier tcgTpmaX509Key = NAMES.branch(tcgTpmaX509, "tcgTpmaX509Key", "1");

    // TCG TPMA X509 Key OIDs
    public static final ASN1ObjectIdentifier tcgTpmaX509KeyUsage = NAMES.branch(tcgTpmaX509Key, "tcgTpmaX509KeyUsage", "1");

    // TCG Certificate Authority OIDs
    public static final ASN1ObjectIdentifier tcgCaPolicy = NAMES.branch(tcgCa, "tcgCaPolicy", "1");

    // TCG CA Policy OIDs
    public static final ASN1ObjectIdentifier tcgCapVerifiedTPMResidency = NAMES.branch(tcgCaPolicy, "tcgCapVerifiedTPMResidency", "1");
    public static final ASN1ObjectIdentifier tcgCapVerifiedTPMFixed = NAMES.branch(tcgCaPolicy, "tcgCapVerifiedTPMFixed", "2");
    public static final ASN1ObjectIdentifier tcgCapVerifiedTPMRestricted = NAMES.branch(tcgCaPolicy, "tcgCapVerifiedTPMRestricted", "3");
    public static final ASN1ObjectIdentifier tcgCapVerifiedPlatformCertificate = NAMES.branch(tcgCaPolicy, "tcgCapVerifiedPlatformCertificate", "4");

    // TCG Trusted Network Connect OIDs
    public static final ASN1ObjectIdentifier tcgTncIfm = NAMES.branch(tcgTnc, "tcgTncIfm", "1");
    public static final ASN1ObjectIdentifier tcgTncIfftnc = NAMES.branch(tcgTnc, "tcgTncIfftnc", "2");

    // TCG TNC IF-M OIDs
    public static final ASN1ObjectIdentifier tcgTncIfmCms = NAMES.branch(tcgTncIfm, "tcgTncIfmCms", "1");

    // TCG IFM CMS OIDs
    public static final ASN1ObjectIdentifier tcgTncIfmCmsIfmSecurityCapabilities = NAMES.branch(tcgTncIfmCms, "tcgTncIfmCmsIfmSecurityCapabilities", "1");

    // TCG TNC Federated TNC OIDs
    public static final ASN1ObjectIdentifier tcgTncIfftncPosture = NAMES.branch(tcgTncIfftnc, "tcgTncIfftncPosture", "1");
    public static final ASN1ObjectIdentifier tcgTncIfftncEiu = NAMES.branch(tcgTncIfftnc, "tcgTncIfftncEiu", "2");
    public static final ASN1ObjectIdentifier tcgTncIfftncEndpoint = NAMES.branch(tcgTncIfftnc, "tcgTncIfftncEndpoint", "3");

    // TCG TNC Endpoint Identity OIDs
    public static final ASN1ObjectIdentifier tcgTncIfftncEiuNameIdentifier = NAMES.branch(tcgTncIfftncEiu, "tcgTncIfftncEiuNameIdentifier", "1");
    public static final ASN1ObjectIdentifier tcgTncIfftncEiuSamlAaEntityId = NAMES.branch(tcgTncIfftncEiu, "tcgTncIfftncEiuSamlAaEntityId", "2");

    // TCG TNC Endpoint Attribute OIDs
    public static final ASN1ObjectIdentifier tcgTncIfftncEndpointFtncServiceEndpoint = NAMES.branch(tcgTncIfftncEndpoint, "tcgTncIfftncEndpointFtncServiceEndpoint", "1");
    public static final ASN1ObjectIdentifier tcgTncIfftncEndpointOldestReceivedInformationAge = NAMES.branch(tcgTncIfftncEndpoint, "tcgTncIfftncEndpointOldestReceivedInformationAge", "2");
    public static final ASN1ObjectIdentifier tcgTncIfftncEndpointIftnccsAccessRecommendation = NAMES.branch(tcgTncIfftncEndpoint, "tcgTncIfftncEndpointIftnccsAccessRecommendation", "3");
    public static final ASN1ObjectIdentifier tcgTncIfftncEndpointIfmapResultFilters = NAMES.branch(tcgTncIfftncEndpoint, "tcgTncIfftncEndpointIfmapResultFilters", "4");

    // TCG Address OIDs
    public static final ASN1ObjectIdentifier tcgAddressEthernetMac = NAMES.branch(tcgAddress, "tcgAddressEthernetMac", "1");
    public static final ASN1ObjectIdentifier tcgAddressWlanMac = NAMES.branch(tcgAddress, "tcgAddressWlanMac", "2");
    public static final ASN1ObjectIdentifier tcgAddressBluetoothMac = NAMES.branch(tcgAddress, "tcgAddressBluetoothMac", "3");

    // TCG Registry OIDs
    public static final ASN1ObjectIdentifier tcgRegistryPlatformClass = NAMES.branch(tcgRegistry, "tcgRegistryPlatformClass", "1");
    public static final ASN1ObjectIdentifier tcgRegistryVendorId = NAMES.branch(tcgRegistry, "tcgRegistryVendorId", "2");
    public static final ASN1ObjectIdentifier tcgRegistryComponentClass = NAMES.branch(tcgRegistry, "tcgRegistryComponentClass", "3");

    // TCG Platform Class Registry OIDs
    public static final ASN1ObjectIdentifier tcgRegistryPlatformClassTcg = NAMES.branch(tcgRegistryPlatformClass, "tcgRegistryPlatformClassTcg", "1");

    // TCG Vendor Id Registry OIDs
    public static final ASN1ObjectIdentifier tcgRegistryVendorIdTcg = NAMES.branch(tcgRegistryVendorId, "tcgRegistryVendorIdTcg", "1");
    public static final ASN1ObjectIdentifier tcgRegistryVendorIdIana = NAMES.branch(tcgRegistryVendorId, "tcgRegistryVendorIdIana", "2");

    // TCG Component Class Registry OIDs
    public static final ASN1ObjectIdentifier tcgRegistryComponentClassTcg = NAMES.branch(tcgRegistryComponentClass, "tcgRegistryComponentClassTcg", "1");
    public static final ASN1ObjectIdentifier tcgRegistryComponentClassIetf = NAMES.branch(tcgRegistryComponentClass, "tcgRegistryComponentClassIetf", "2");
    public static final ASN1ObjectIdentifier tcgRegistryComponentClassDmtf = NAMES.branch(tcgRegistryComponentClass, "tcgRegistryComponentClassDmtf", "3");
    public static final ASN1ObjectIdentifier tcgRegistryComponentClassPcie = NAMES.branch(tcgRegistryComponentClass, "tcgRegistryComponentClassPcie", "4");
    public static final ASN1ObjectIdentifier tcgRegistryComponentClassDisk = NAMES.branch(tcgRegistryComponentClass, "tcgRegistryComponentClassDisk", "5");

    // TCG Trait OIDs
    public static final ASN1ObjectIdentifier tcgTrId = NAMES.branch(tcgTraits, "tcgTrId", "1");
    public static final ASN1ObjectIdentifier tcgTrCategory = NAMES.branch(tcgTraits, "tcgTrCategory", "2");
    public static final ASN1ObjectIdentifier tcgTrRegistry = NAMES.branch(tcgTraits, "tcgTrRegistry", "3");

    // TCG Trait ID OIDs
    public static final ASN1ObjectIdentifier tcgTrIdBoolean = NAMES.branch(tcgTrId, "tcgTrIdBoolean", "1");
    public static final ASN1ObjectIdentifier tcgTrIdCertificateIdentifier = NAMES.branch(tcgTrId, "tcgTrIdCertificateIdentifier", "2");
    public static final ASN1ObjectIdentifier tcgTrIdCommonCriteria = NAMES.branch(tcgTrId, "tcgTrIdCommonCriteria", "3");
    public static final ASN1ObjectIdentifier tcgTrIdComponentClass = NAMES.branch(tcgTrId, "tcgTrIdComponentClass", "4");
    public static final ASN1ObjectIdentifier tcgTrIdComponentIdentifierV11 = NAMES.branch(tcgTrId, "tcgTrIdComponentIdentifierV11", "5");
    public static final ASN1ObjectIdentifier tcgTrIdFipsLevel = NAMES.branch(tcgTrId, "tcgTrIdFipsLevel", "6");
    public static final ASN1ObjectIdentifier tcgTrIdIso9000Level = NAMES.branch(tcgTrId, "tcgTrIdIso9000Level", "7");
    public static final ASN1ObjectIdentifier tcgTrIdNetworkMac = NAMES.branch(tcgTrId, "tcgTrIdNetworkMac", "8");
    public static final ASN1ObjectIdentifier tcgTrIdOid = NAMES.branch(tcgTrId, "tcgTrIdOid", "9");
    public static final ASN1ObjectIdentifier tcgTrIdPen = NAMES.branch(tcgTrId, "tcgTrIdPen", "10");
    public static final ASN1ObjectIdentifier tcgTrIdPlatformFirmwareCapabilities = NAMES.branch(tcgTrId, "tcgTrIdPlatformFirmwareCapabilities", "11");
    public static final ASN1ObjectIdentifier tcgTrIdPlatformFirmwareSignatureVerification = NAMES.branch(tcgTrId, "tcgTrIdPlatformFirmwareSignatureVerification", "12");
    public static final ASN1ObjectIdentifier tcgTrIdPlatformFirmwareUpdateCompliance = NAMES.branch(tcgTrId, "tcgTrIdPlatformFirmwareUpdateCompliance", "13");
    public static final ASN1ObjectIdentifier tcgTrIdPlatformHardwareCapabilities = NAMES.branch(tcgTrId, "tcgTrIdPlatformHardwareCapabilities", "14");
    public static final ASN1ObjectIdentifier tcgTrIdRtm = NAMES.branch(tcgTrId, "tcgTrIdRtm", "15");
    public static final ASN1ObjectIdentifier tcgTrIdStatus = NAMES.branch(tcgTrId, "tcgTrIdStatus", "16");
    public static final ASN1ObjectIdentifier tcgTrIdUri = NAMES.branch(tcgTrId, "tcgTrIdUri", "17");
    public static final ASN1ObjectIdentifier tcgTrIdUtf8String = NAMES.branch(tcgTrId, "tcgTrIdUtf8String", "18");
    public static final ASN1ObjectIdentifier tcgTrIdIa5String = NAMES.branch(tcgTrId, "tcgTrIdIa5String", "19");
    public static final ASN1ObjectIdentifier tcgTrIdPemCertString = NAMES.branch(tcgTrId, "tcgTrIdPemCertString", "20");
    public static final ASN1ObjectIdentifier tcgTrIdPublicKey = NAMES.branch(tcgTrId, "tcgTrIdPublicKey", "21");
    public static final ASN1ObjectIdentifier tcgTrIdEntGeoLocation = NAMES.branch(tcgTrId, "tcgTrIdEntGeoLocation", "22");
    public static final ASN1ObjectIdentifier tcgTrIdCountryOfOrigin = NAMES.branch(tcgTrId, "tcgTrIdCountryOfOrigin", "23");

    // TCG Trait Category OIDs
    public static final ASN1ObjectIdentifier tcgTrCatPlatformManufacturer = NAMES.branch(tcgTrCategory, "tcgTrCatPlatformManufacturer", "1");
    public static final ASN1ObjectIdentifier tcgTrCatPlatformModel = NAMES.branch(tcgTrCategory, "tcgTrCatPlatformModel", "2");
    public static final ASN1ObjectIdentifier tcgTrCatPlatformVersion = NAMES.branch(tcgTrCategory, "tcgTrCatPlatformVersion", "3");
    public static final ASN1ObjectIdentifier tcgTrCatPlatformSerial = NAMES.branch(tcgTrCategory, "tcgTrCatPlatformSerial", "4");
    public static final ASN1ObjectIdentifier tcgTrCatPlatformManufactureridentifier = NAMES.branch(tcgTrCategory, "tcgTrCatPlatformManufactureridentifier", "5");
    public static final ASN1ObjectIdentifier tcgTrCatPlatformOwnership = NAMES.branch(tcgTrCategory, "tcgTrCatPlatformOwnership", "6");
    public static final ASN1ObjectIdentifier tcgTrCatComponentClass = NAMES.branch(tcgTrCategory, "tcgTrCatComponentClass", "7");
    public static final ASN1ObjectIdentifier tcgTrCatComponentManufacturer = NAMES.branch(tcgTrCategory, "tcgTrCatComponentManufacturer", "8");
    public static final ASN1ObjectIdentifier tcgTrCatComponentModel = NAMES.branch(tcgTrCategory, "tcgTrCatComponentModel", "9");
    public static final ASN1ObjectIdentifier tcgTrCatComponentSerial = NAMES.branch(tcgTrCategory, "tcgTrCatComponentSerial", "10");
    public static final ASN1ObjectIdentifier tcgTrCatComponentStatus = NAMES.branch(tcgTrCategory, "tcgTrCatComponentStatus", "11");
    public static final ASN1ObjectIdentifier tcgTrCatComponentLocation = NAMES.branch(tcgTrCategory, "tcgTrCatComponentLocation", "12");
    public static final ASN1ObjectIdentifier tcgTrCatComponentRevision = NAMES.branch(tcgTrCategory, "tcgTrCatComponentRevision", "13");
    public static final ASN1ObjectIdentifier tcgTrCatComponentFieldReplaceable = NAMES.branch(tcgTrCategory, "tcgTrCatComponentFieldReplaceable", "14");
    public static final ASN1ObjectIdentifier tcgTrCatEkCertificate = NAMES.branch(tcgTrCategory, "tcgTrCatEkCertificate", "15");
    public static final ASN1ObjectIdentifier tcgTrCatIakCertificate = NAMES.branch(tcgTrCategory, "tcgTrCatIakCertificate", "16");
    public static final ASN1ObjectIdentifier tcgTrCatIdevidCertificate = NAMES.branch(tcgTrCategory, "tcgTrCatIdevidCertificate", "17");
    public static final ASN1ObjectIdentifier tcgTrCatDiceCertificate = NAMES.branch(tcgTrCategory, "tcgTrCatDiceCertificate", "18");
    public static final ASN1ObjectIdentifier tcgTrCatSpdmCertificate = NAMES.branch(tcgTrCategory, "tcgTrCatSpdmCertificate", "19");
    public static final ASN1ObjectIdentifier tcgTrCatPemCertificate = NAMES.branch(tcgTrCategory, "tcgTrCatPemCertificate", "20");
    public static final ASN1ObjectIdentifier tcgTrCatPlatformCertificate = NAMES.branch(tcgTrCategory, "tcgTrCatPlatformCertificate", "21");
    public static final ASN1ObjectIdentifier tcgTrCatDeltaPlatformCertificate = NAMES.branch(tcgTrCategory, "tcgTrCatDeltaPlatformCertificate", "22");
    public static final ASN1ObjectIdentifier tcgTrCatRebasePlatformCertificate = NAMES.branch(tcgTrCategory, "tcgTrCatRebasePlatformCertificate", "23");
    public static final ASN1ObjectIdentifier tcgTrCatGenericCertificate = NAMES.branch(tcgTrCategory, "tcgTrCatGenericCertificate", "24");
    public static final ASN1ObjectIdentifier tcgTrCatCommonCriteria = NAMES.branch(tcgTrCategory, "tcgTrCatCommonCriteria", "25");
    public static final ASN1ObjectIdentifier tcgTrCatComponentIdentifierV11 = NAMES.branch(tcgTrCategory, "tcgTrCatComponentIdentifierV11", "26");
    public static final ASN1ObjectIdentifier tcgTrCatFipsLevel = NAMES.branch(tcgTrCategory, "tcgTrCatFipsLevel", "27");
    public static final ASN1ObjectIdentifier tcgTrCatIso9000 = NAMES.branch(tcgTrCategory, "tcgTrCatIso9000", "28");
    public static final ASN1ObjectIdentifier tcgTrCatNetworkMac = NAMES.branch(tcgTrCategory, "tcgTrCatNetworkMac", "29");
    public static final ASN1ObjectIdentifier tcgTrCatOid = NAMES.branch(tcgTrCategory, "tcgTrCatOid", "30");
    public static final ASN1ObjectIdentifier tcgTrCatPen = NAMES.branch(tcgTrCategory, "tcgTrCatPen", "31");
    public static final ASN1ObjectIdentifier tcgTrCatPlatformFirmwareCapabilities = NAMES.branch(tcgTrCategory, "tcgTrCatPlatformFirmwareCapabilities", "32");
    public static final ASN1ObjectIdentifier tcgTrCatPlatformHardwareCapabilities = NAMES.branch(tcgTrCategory, "tcgTrCatPlatformHardwareCapabilities", "33");
    public static final ASN1ObjectIdentifier tcgTrCatPlatformFirmwareSignatureVerification = NAMES.branch(tcgTrCategory, "tcgTrCatPlatformFirmwareSignatureVerification", "34");
    public static final ASN1ObjectIdentifier tcgTrCatPlatformFirmwareUpdateCompliance = NAMES.branch(tcgTrCategory, "tcgTrCatPlatformFirmwareUpdateCompliance", "35");
    public static final ASN1ObjectIdentifier tcgTrCatRtm = NAMES.branch(tcgTrCategory, "tcgTrCatRtm", "36");
    public static final ASN1ObjectIdentifier tcgTrCatPublicKey = NAMES.branch(tcgTrCategory, "tcgTrCatPublicKey", "37");
    public static final ASN1ObjectIdentifier tcgTrCatComponentPartNumber = NAMES.branch(tcgTrCategory, "tcgTrCatComponentPartNumber", "38");
    public static final ASN1ObjectIdentifier tcgTrCatEntGeoLocation = NAMES.branch(tcgTrCategory, "tcgTrCatEntGeoLocation", "39");
    public static final ASN1ObjectIdentifier tcgTrCatCountryOfOrigin = NAMES.branch(tcgTrCategory, "tcgTrCatCountryOfOrigin", "40");

    // TCG Trait Registry OIDs
    public static final ASN1ObjectIdentifier tcgTrRegNone = NAMES.branch(tcgTrRegistry, "tcgTrRegNone", "1");

    // TCG SNMP/MIB OIDs  Look to put them into a tree in the future
    public static final ASN1ObjectIdentifier tcgTpmQuoteMibVerBase = NAMES.root("tcgTpmQuoteMibVerBase", "1.3.6.1.4.1.21911.1.1.1.1");
    public static final ASN1ObjectIdentifier tcgTpmQuoteMibVersion = NAMES.root("tcgTpmQuoteMibVersion", "1.3.6.1.4.1.21911.1.1.1.2");
    public static final ASN1ObjectIdentifier tcgTpmQuoteMibGeneralVersionInfo = NAMES.root("tcgTpmQuoteMibGeneralVersionInfo", "1.3.6.1.4.1.21911.1.1.1.3");
    public static final ASN1ObjectIdentifier tcgTpmQuoteLockHolderIpAddrType = NAMES.root("tcgTpmQuoteLockHolderIpAddrType", "1.3.6.1.4.1.21911.1.1.2.1.1");
    public static final ASN1ObjectIdentifier tcgTpmQuoteLockHolderIpAddress = NAMES.root("tcgTpmQuoteLockHolderIpAddress", "1.3.6.1.4.1.21911.1.1.2.1.2");
    public static final ASN1ObjectIdentifier tcgTpmQuoteLockNotification = NAMES.root("tcgTpmQuoteLockNotification", "1.3.6.1.4.1.21911.1.1.2.2.1");
    public static final ASN1ObjectIdentifier tcgTpmSelector = NAMES.root("tcgTpmSelector", "1.3.6.1.4.1.21911.1.1.3.1.1.1");
    public static final ASN1ObjectIdentifier tcgTpmClass = NAMES.root("tcgTpmClass", "1.3.6.1.4.1.21911.1.1.3.1.1.2");
    public static final ASN1ObjectIdentifier tcgTpmSpecRev = NAMES.root("tcgTpmSpecRev", "1.3.6.1.4.1.21911.1.1.3.1.1.3");
    public static final ASN1ObjectIdentifier tcgTpmSelectorDescription = NAMES.root("tcgTpmSelectorDescription", "1.3.6.1.4.1.21911.1.1.3.1.1.4");
    public static final ASN1ObjectIdentifier tcgTpmFirmwareVersion = NAMES.root("tcgTpmFirmwareVersion", "1.3.6.1.4.1.21911.1.1.3.1.1.5");
    public static final ASN1ObjectIdentifier tcgTpmQuoteLockTpmSelector = NAMES.root("tcgTpmQuoteLockTpmSelector", "1.3.6.1.4.1.21911.1.1.4.1.1.1");
    public static final ASN1ObjectIdentifier tcgTpmQuoteTpmLockVal = NAMES.root("tcgTpmQuoteTpmLockVal", "1.3.6.1.4.1.21911.1.1.4.1.1.2");
    public static final ASN1ObjectIdentifier tcgTpmQuoteLockTimeout = NAMES.root("tcgTpmQuoteLockTimeout", "1.3.6.1.4.1.21911.1.1.4.1.1.3");
    public static final ASN1ObjectIdentifier tcgTpmQuoteCertTpmSelector = NAMES.root("tcgTpmQuoteCertTpmSelector", "1.3.6.1.4.1.21911.1.1.5.1.1.1");
    public static final ASN1ObjectIdentifier tcgTpmQuoteCertChainIndex = NAMES.root("tcgTpmQuoteCertChainIndex", "1.3.6.1.4.1.21911.1.1.5.1.1.2");
    public static final ASN1ObjectIdentifier tcgTpmQuoteCertType = NAMES.root("tcgTpmQuoteCertType", "1.3.6.1.4.1.21911.1.1.5.1.1.3");
    public static final ASN1ObjectIdentifier tcgTpmQuoteCertFragmentIndex = NAMES.root("tcgTpmQuoteCertFragmentIndex", "1.3.6.1.4.1.21911.1.1.5.1.1.4");
    public static final ASN1ObjectIdentifier tcgTpmQuoteCertBuf = NAMES.root("tcgTpmQuoteCertBuf", "1.3.6.1.4.1.21911.1.1.5.1.1.5");
    public static final ASN1ObjectIdentifier tcgTpmQuoteCertStatus = NAMES.root("tcgTpmQuoteCertStatus", "1.3.6.1.4.1.21911.1.1.5.1.1.6");
    public static final ASN1ObjectIdentifier tcgTpmQuoteTpmSelector = NAMES.root("tcgTpmQuoteTpmSelector", "1.3.6.1.4.1.21911.1.1.5.2.1.1");
    public static final ASN1ObjectIdentifier tcgTpmQuoteLockValue = NAMES.root("tcgTpmQuoteLockValue", "1.3.6.1.4.1.21911.1.1.5.2.1.2");
    public static final ASN1ObjectIdentifier tcgTpmQuoteCertSelector = NAMES.root("tcgTpmQuoteCertSelector", "1.3.6.1.4.1.21911.1.1.5.2.1.3");
    public static final ASN1ObjectIdentifier tcgTpmQuoteReqType = NAMES.root("tcgTpmQuoteReqType", "1.3.6.1.4.1.21911.1.1.5.2.1.4");
    public static final ASN1ObjectIdentifier tcgTpmQuoteNonce = NAMES.root("tcgTpmQuoteNonce", "1.3.6.1.4.1.21911.1.1.5.2.1.5");
    public static final ASN1ObjectIdentifier tcgTpmQuoteDigestSelector = NAMES.root("tcgTpmQuoteDigestSelector", "1.3.6.1.4.1.21911.1.1.5.2.1.6");
    public static final ASN1ObjectIdentifier tcgTpmQuotePcrSelector = NAMES.root("tcgTpmQuotePcrSelector", "1.3.6.1.4.1.21911.1.1.5.2.1.7");
    public static final ASN1ObjectIdentifier tcgTpmQuotePCRDigestAlg = NAMES.root("tcgTpmQuotePCRDigestAlg", "1.3.6.1.4.1.21911.1.1.5.2.1.8");
    public static final ASN1ObjectIdentifier tcgTpmQuoteRespType = NAMES.root("tcgTpmQuoteRespType", "1.3.6.1.4.1.21911.1.1.5.2.1.9");
    public static final ASN1ObjectIdentifier tcgTpmQuoteQualifiedSigner = NAMES.root("tcgTpmQuoteQualifiedSigner", "1.3.6.1.4.1.21911.1.1.5.2.1.10");
    public static final ASN1ObjectIdentifier tcgTpmQuoteClockInfo = NAMES.root("tcgTpmQuoteClockInfo", "1.3.6.1.4.1.21911.1.1.5.2.1.11");
    public static final ASN1ObjectIdentifier tcgTpmQuoteFirmwareVersion = NAMES.root("tcgTpmQuoteFirmwareVersion", "1.3.6.1.4.1.21911.1.1.5.2.1.12");
    public static final ASN1ObjectIdentifier tcgTpmQuote = NAMES.root("tcgTpmQuote", "1.3.6.1.4.1.21911.1.1.5.2.1.13");
    public static final ASN1ObjectIdentifier tcgTpmQuoteLogFileLines = NAMES.root("tcgTpmQuoteLogFileLines", "1.3.6.1.4.1.21911.1.1.5.2.1.14");
    public static final ASN1ObjectIdentifier tcgTpmQuotePCRDigest = NAMES.root("tcgTpmQuotePCRDigest", "1.3.6.1.4.1.21911.1.1.5.2.1.15");
    public static final ASN1ObjectIdentifier tcgTpmQuoteRowStatus = NAMES.root("tcgTpmQuoteRowStatus", "1.3.6.1.4.1.21911.1.1.5.2.1.16");
    public static final ASN1ObjectIdentifier tcgTpmQuoteLogTpmSelector = NAMES.root("tcgTpmQuoteLogTpmSelector", "1.3.6.1.4.1.21911.1.1.5.3.1.1");
    public static final ASN1ObjectIdentifier tcgTpmQuoteLogSelector = NAMES.root("tcgTpmQuoteLogSelector", "1.3.6.1.4.1.21911.1.1.5.3.1.2");
    public static final ASN1ObjectIdentifier tcgTpmQuoteLogLineNumber = NAMES.root("tcgTpmQuoteLogLineNumber", "1.3.6.1.4.1.21911.1.1.5.3.1.3");
    public static final ASN1ObjectIdentifier tcgTpmQuoteLogFragmentIndex = NAMES.root("tcgTpmQuoteLogFragmentIndex", "1.3.6.1.4.1.21911.1.1.5.3.1.4");
    public static final ASN1ObjectIdentifier tcgTpmQuoteLogLineBuf = NAMES.root("tcgTpmQuoteLogLineBuf", "1.3.6.1.4.1.21911.1.1.5.3.1.5");
    public static final ASN1ObjectIdentifier tcgTpmQuoteLogStatus = NAMES.root("tcgTpmQuoteLogStatus", "1.3.6.1.4.1.21911.1.1.5.3.1.6");
    public static final ASN1ObjectIdentifier tcgTpmQuoteNotificationGroup = NAMES.root("tcgTpmQuoteNotificationGroup", "1.3.6.1.4.1.21911.1.1.6");
    public static final ASN1ObjectIdentifier tcgTpmSelectionGroup = NAMES.root("tcgTpmSelectionGroup", "1.3.6.1.4.1.21911.1.1.7");
    public static final ASN1ObjectIdentifier tcgTpmQuoteObjectGroup = NAMES.root("tcgTpmQuoteObjectGroup", "1.3.6.1.4.1.21911.1.1.8");
    public static final ASN1ObjectIdentifier tcgTpmQuoteMibVersionGroup = NAMES.root("tcgTpmQuoteMibVersionGroup", "1.3.6.1.4.1.21911.1.1.9");

    // Standard X.509 extensions that paccor reads, checks, or deliberately rejects. Only names are added here: the
    // OIDs stay BouncyCastle's. An extension that is not listed is shown as its dotted OID.
    static {
        NAMES.register("subjectDirectoryAttributes", Extension.subjectDirectoryAttributes);
        NAMES.register("subjectKeyIdentifier", Extension.subjectKeyIdentifier);
        NAMES.register("keyUsage", Extension.keyUsage);
        NAMES.register("subjectAlternativeName", Extension.subjectAlternativeName);
        NAMES.register("basicConstraints", Extension.basicConstraints);
        NAMES.register("deltaCRLIndicator", Extension.deltaCRLIndicator);
        NAMES.register("issuingDistributionPoint", Extension.issuingDistributionPoint);
        NAMES.register("cRLDistributionPoints", Extension.cRLDistributionPoints);
        NAMES.register("certificatePolicies", Extension.certificatePolicies);
        NAMES.register("policyMappings", Extension.policyMappings);
        NAMES.register("authorityKeyIdentifier", Extension.authorityKeyIdentifier);
        NAMES.register("policyConstraints", Extension.policyConstraints);
        NAMES.register("extendedKeyUsage", Extension.extendedKeyUsage);
        NAMES.register("inhibitAnyPolicy", Extension.inhibitAnyPolicy);
        NAMES.register("authorityInfoAccess", Extension.authorityInfoAccess);
        NAMES.register("targetInformation", Extension.targetInformation);
    }

    /**
     * Every name registered above, by OID. Must stay the last static field.
     */
    static final Map<ASN1ObjectIdentifier, String> NAMES_BY_OID = NAMES.names();
}
