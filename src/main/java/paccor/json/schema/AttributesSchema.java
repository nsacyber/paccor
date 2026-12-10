package paccor.json.schema;

import lombok.Getter;

/**
 * JSON keys of the attributes JSON file of {@code certgen}: the TCG platform certificate attributes, and the TPM
 * attributes of version 1.0 certificates.
 */
public final class AttributesSchema {
    /**
     * JSON key {@value}: TCG Platform Specification. Version and platform class.
     */
    public static final String TCG_PLATFORM_SPECIFICATION = "tCGPlatformSpecification";
    /**
     * JSON key {@value}: TCG Credential Specification version. Major, Minor, Revision.
     */
    public static final String TCG_CREDENTIAL_SPECIFICATION = "tCGCredentialSpecification";
    /**
     * JSON key {@value}: TBB Security assertions. CC, FIPS, RTM, ISO9000.
     */
    public static final String TBB_SECURITY_ASSERTIONS = "tBBSecurityAssertions";
    /**
     * JSON key {@value}: Platform configuration URI.
     */
    public static final String PLATFORM_CONFIG_URI = "platformConfigUri";
    /**
     * JSON key {@value}: List of previous platform certificates. Accepts explicit trait JSON or FILE-backed certificate entries.
     */
    public static final String PREVIOUS_PLATFORM_CERTIFICATES = "previousPlatformCertificates";
    /**
     * JSON key {@value}: Cryptographic anchors for the platform. Accepts explicit trait JSON or FILE-backed certificate entries. FILE entries should use CertificateIdentifierTrait categories such as EK, DICE, or SPDM certificate categories.
     */
    public static final String CRYPTOGRAPHIC_ANCHORS = "cryptographicAnchors";
    /**
     * JSON key {@value}: This attribute identifies the owner or user of the platform, at the time of issuance of the Platform Certificate or Delta Platform Certificate.
     */
    public static final String PLATFORM_OWNERSHIP = "platformOwnership";
    /**
     * JSON key {@value}: This attribute provides a mechanism for platform manufacturers to make platform manufacturer-specific assertions about the manufacturing and supply chain properties of the platform.
     */
    public static final String MANUFACTURING_ASSERTIONS = "manufacturingAssertions";
    /**
     * JSON key {@value}: Legacy v1.0 TCPA specification version.
     */
    public static final String TCPA_SPEC_VERSION = "tCPASpecVersion";
    /**
     * JSON key {@value}: Legacy v1.0 TPM manufacturer string.
     */
    public static final String TPM_MANUFACTURER = "tPMManufacturer";
    /**
     * JSON key {@value}: Legacy v1.0 TPM model string.
     */
    public static final String TPM_MODEL = "tPMModel";
    /**
     * JSON key {@value}: Legacy v1.0 TPM version string.
     */
    public static final String TPM_VERSION = "tPMVersion";
    /**
     * JSON key {@value}: Legacy v1.0 TPM specification details.
     */
    public static final String TPM_SPECIFICATION = "tPMSpecification";
    /**
     * JSON key {@value}: Legacy v1.0 TPM security assertions.
     */
    public static final String TPM_SECURITY_ASSERTIONS = "tPMSecurityAssertions";

    private AttributesSchema() {}

    /**
     * The attributes, with their descriptions for the generated JSON schema.
     */
    @Getter
    public enum Field implements JsonSchemaField {
        /**
         * TCG Platform Specification. Version and platform class.
         */
        TCG_PLATFORM_SPECIFICATION_FIELD(AttributesSchema.TCG_PLATFORM_SPECIFICATION,
                "TCG Platform Specification. Version and platform class."),
        /**
         * TCG Credential Specification version. Major, Minor, Revision.
         */
        TCG_CREDENTIAL_SPECIFICATION_FIELD(AttributesSchema.TCG_CREDENTIAL_SPECIFICATION,
                "TCG Credential Specification version. Major, Minor, Revision."),
        /**
         * TBB Security assertions. CC, FIPS, RTM, ISO9000.
         */
        TBB_SECURITY_ASSERTIONS_FIELD(AttributesSchema.TBB_SECURITY_ASSERTIONS,
                "TBB Security assertions. CC, FIPS, RTM, ISO9000."),
        /**
         * Platform configuration URI.
         */
        PLATFORM_CONFIG_URI_FIELD(AttributesSchema.PLATFORM_CONFIG_URI,
                "Platform configuration URI."),
        /**
         * List of previous platform certificates. Accepts explicit trait JSON or FILE-backed certificate entries.
         */
        PREVIOUS_PLATFORM_CERTIFICATES_FIELD(AttributesSchema.PREVIOUS_PLATFORM_CERTIFICATES,
                "List of previous platform certificates. Accepts explicit trait JSON or FILE-backed certificate entries."),
        /**
         * Cryptographic anchors for the platform. Accepts explicit trait JSON or FILE-backed certificate entries. FILE entries should use CertificateIdentifierTrait categories such as EK, DICE, or SPDM certificate categories.
         */
        CRYPTOGRAPHIC_ANCHORS_FIELD(AttributesSchema.CRYPTOGRAPHIC_ANCHORS,
                "Cryptographic anchors for the platform. Accepts explicit trait JSON or FILE-backed certificate entries. FILE entries should use CertificateIdentifierTrait categories such as EK, DICE, or SPDM certificate categories."),
        /**
         * This attribute identifies the owner or user of the platform, at the time of issuance of the Platform Certificate or Delta Platform Certificate.
         */
        PLATFORM_OWNERSHIP_FIELD(AttributesSchema.PLATFORM_OWNERSHIP,
                "This attribute identifies the owner or user of the platform, at the time of issuance of the Platform Certificate or Delta Platform Certificate."),
        /**
         * This attribute provides a mechanism for platform manufacturers to make platform manufacturer-specific assertions about the manufacturing and supply chain properties of the platform.
         */
        MANUFACTURING_ASSERTIONS_FIELD(AttributesSchema.MANUFACTURING_ASSERTIONS,
                "This attribute provides a mechanism for platform manufacturers to make platform manufacturer-specific assertions about the manufacturing and supply chain properties of the platform."),
        /**
         * Legacy v1.0 TCPA specification version.
         */
        TCPA_SPEC_VERSION_FIELD(AttributesSchema.TCPA_SPEC_VERSION,
                "Legacy v1.0 TCPA specification version."),
        /**
         * Legacy v1.0 TPM manufacturer string.
         */
        TPM_MANUFACTURER_FIELD(AttributesSchema.TPM_MANUFACTURER,
                "Legacy v1.0 TPM manufacturer string."),
        /**
         * Legacy v1.0 TPM model string.
         */
        TPM_MODEL_FIELD(AttributesSchema.TPM_MODEL,
                "Legacy v1.0 TPM model string."),
        /**
         * Legacy v1.0 TPM version string.
         */
        TPM_VERSION_FIELD(AttributesSchema.TPM_VERSION,
                "Legacy v1.0 TPM version string."),
        /**
         * Legacy v1.0 TPM specification details.
         */
        TPM_SPECIFICATION_FIELD(AttributesSchema.TPM_SPECIFICATION,
                "Legacy v1.0 TPM specification details."),
        /**
         * Legacy v1.0 TPM security assertions.
         */
        TPM_SECURITY_ASSERTIONS_FIELD(AttributesSchema.TPM_SECURITY_ASSERTIONS,
                "Legacy v1.0 TPM security assertions.");

        private final String jsonName;
        private final String descriptionText;

        Field(String jsonName, String descriptionText) {
            this.jsonName = jsonName;
            this.descriptionText = descriptionText;
        }

        @Override
        public String description() {
            return descriptionText;
        }
    }
}
