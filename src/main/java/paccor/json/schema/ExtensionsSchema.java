package paccor.json.schema;

import java.util.List;
import lombok.Getter;

/**
 * JSON keys of the extensions JSON file of {@code certgen}.
 */
public final class ExtensionsSchema {
    /**
     * JSON key {@value}: Certificate Policies.
     */
    public static final String CERTIFICATE_POLICIES = "certificatePolicies";
    /**
     * JSON key {@value}: Authority Information Access.
     */
    public static final String AUTHORITY_INFORMATION_ACCESS = "authorityInformationAccess";
    /**
     * JSON key {@value}: CRL Distribution Points.
     */
    public static final String CRL_DIST_POINT = "crlDistPoint";
    /**
     * JSON key {@value}: Key Usage.
     */
    public static final String KEY_USAGE = "keyUsage";
    /**
     * JSON key {@value}: Targeting Information.
     */
    public static final String TARGETING_INFORMATION = "targetingInformation";

    private ExtensionsSchema() {}

    /**
     * The extensions.
     */
    @Getter
    public enum Field implements JsonSchemaField {
        /**
         * Certificate Policies.
         */
        CERTIFICATE_POLICIES_FIELD(ExtensionsSchema.CERTIFICATE_POLICIES),
        /**
         * Authority Information Access.
         */
        AUTHORITY_INFORMATION_ACCESS_FIELD(ExtensionsSchema.AUTHORITY_INFORMATION_ACCESS,
                List.of(AuthorityInformationAccessSchema.AUTHORITY_INFO_ACCESS)),
        /**
         * CRL Distribution Points.
         */
        CRL_DIST_POINT_FIELD(ExtensionsSchema.CRL_DIST_POINT,
                List.of(CrlDistributionPointsSchema.CRL_DISTRIBUTION, CrlDistributionPointsSchema.CRL_DISTRIBUTION_POINTS_ALIAS)),
        /**
         * Key Usage.
         */
        KEY_USAGE_FIELD(ExtensionsSchema.KEY_USAGE),
        /**
         * Targeting Information.
         */
        TARGETING_INFORMATION_FIELD(ExtensionsSchema.TARGETING_INFORMATION,
                List.of(TargetingInformationSchema.TARGET_INFORMATION));

        private final String jsonName;
        private final List<String> aliases;

        Field(String jsonName) {
            this(jsonName, List.of());
        }

        Field(String jsonName, List<String> aliases) {
            this.jsonName = jsonName;
            this.aliases = aliases;
        }
    }
}
