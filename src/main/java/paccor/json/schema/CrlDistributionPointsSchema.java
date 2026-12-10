package paccor.json.schema;

import java.util.List;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.bouncycastle.asn1.x509.DistributionPointName;

/**
 * JSON keys of the CRL Distribution Points extension in extensions JSON (RFC 5280):
 * <pre>{@code
 * CRLDistributionPoints ::= SEQUENCE SIZE (1..MAX) OF DistributionPoint
 *
 * DistributionPoint ::= SEQUENCE {
 *      distributionPoint       [0]     DistributionPointName OPTIONAL,
 *      reasons                 [1]     ReasonFlags OPTIONAL,
 *      cRLIssuer               [2]     GeneralNames OPTIONAL }
 *
 * DistributionPointName ::= CHOICE {
 *      fullName                [0]     GeneralNames,
 *      nameRelativeToCRLIssuer [1]     RelativeDistinguishedName }
 * }</pre>
 */
public final class CrlDistributionPointsSchema {
    /**
     * JSON key {@value}: the extension.
     */
    public static final String CRL_DISTRIBUTION_POINTS = "crlDistPoint";
    /**
     * Alternative JSON key for {@link #CRL_DISTRIBUTION_POINTS}: {@value}.
     */
    public static final String CRL_DISTRIBUTION = "crlDistribution";
    /**
     * Alternative JSON key for {@link #CRL_DISTRIBUTION_POINTS}: {@value}.
     */
    public static final String CRL_DISTRIBUTION_POINTS_ALIAS = "crlDistributionPoints";
    /**
     * JSON key {@value}: distributionPoint, a DistributionPointName.
     */
    public static final String DISTRIBUTION_NAME = "distributionName";
    /**
     * JSON key {@value}: which DistributionPointName form is used.
     */
    public static final String TYPE = "type";
    /**
     * JSON key {@value}: the name in that form.
     */
    public static final String NAME = "name";
    /**
     * Alternative JSON key for {@link #NAME}: {@value}.
     */
    public static final String CRL_URI = "crlUri";
    /**
     * JSON key {@value}: reasons.
     */
    public static final String REASON = "reason";
    /**
     * JSON key {@value}: cRLIssuer.
     */
    public static final String ISSUER = "issuer";

    private CrlDistributionPointsSchema() {}

    /**
     * The extension's key in extensions JSON.
     */
    @AllArgsConstructor
    @Getter
    public enum RootField implements JsonSchemaField {
        /**
         * The CRL Distribution Points extension.
         */
        CRL_DISTRIBUTION_POINTS_FIELD(CrlDistributionPointsSchema.CRL_DISTRIBUTION_POINTS,
                List.of(CrlDistributionPointsSchema.CRL_DISTRIBUTION, CrlDistributionPointsSchema.CRL_DISTRIBUTION_POINTS_ALIAS));

        private final String jsonName;
        private final List<String> aliases;

        RootField(String jsonName) {
            this(jsonName, List.of());
        }
    }

    /**
     * The fields of a DistributionPoint.
     */
    @AllArgsConstructor
    @Getter
    public enum DistributionPointField implements JsonSchemaField {
        /**
         * distributionPoint.
         */
        DISTRIBUTION_NAME_FIELD(CrlDistributionPointsSchema.DISTRIBUTION_NAME),
        /**
         * reasons.
         */
        REASON_FIELD(CrlDistributionPointsSchema.REASON),
        /**
         * cRLIssuer.
         */
        ISSUER_FIELD(CrlDistributionPointsSchema.ISSUER);

        private final String jsonName;
    }

    /**
     * The fields of a DistributionPointName.
     */
    @AllArgsConstructor
    @Getter
    public enum DistributionNameField implements JsonSchemaField {
        /**
         * The form: fullName or nameRelativeToCRLIssuer.
         */
        TYPE_FIELD(CrlDistributionPointsSchema.TYPE),
        /**
         * The name.
         */
        NAME_FIELD(CrlDistributionPointsSchema.NAME, JsonSchemaField.aliasList(CrlDistributionPointsSchema.CRL_URI));

        private final String jsonName;
        private final List<String> aliases;

        DistributionNameField(String jsonName) {
            this(jsonName, List.of());
        }
    }

    /**
     * The forms of a DistributionPointName, by JSON value and tag number.
     */
    @Getter
    @RequiredArgsConstructor
    public enum DistributionNameType implements JsonSchemaValue {
        /**
         * GeneralNames form used for a full distribution point name.
         */
        FULL_NAME("fullName", Integer.toString(DistributionPointName.FULL_NAME),
                "GeneralNames form used for a full distribution point name."),
        /**
         * Name relative to the CRL issuer.
         */
        NAME_RELATIVE_TO_CRL_ISSUER("nameRelativeToCrlIssuer",
                Integer.toString(DistributionPointName.NAME_RELATIVE_TO_CRL_ISSUER),
                "Name relative to the CRL issuer.");

        private final String jsonValue;
        private final String asn1Value;
        private final String description;
    }
}
