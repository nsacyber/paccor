package paccor.json.schema;

import java.util.List;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AccessDescription;
import paccor.tcg.credential.EnumWithStringValue;

/**
 * JSON keys of the Authority Information Access extension in extensions JSON (RFC 5280):
 * <pre>{@code
 * AuthorityInfoAccessSyntax ::= SEQUENCE SIZE (1..MAX) OF AccessDescription
 *
 * AccessDescription ::= SEQUENCE {
 *      accessMethod          OBJECT IDENTIFIER,
 *      accessLocation        GeneralName }
 * }</pre>
 */
public final class AuthorityInformationAccessSchema {
    /**
     * JSON key {@value}: the extension.
     */
    public static final String AUTHORITY_INFORMATION_ACCESS = "authorityInformationAccess";
    /**
     * Alternative JSON key for {@link #AUTHORITY_INFORMATION_ACCESS}: {@value}.
     */
    public static final String AUTHORITY_INFO_ACCESS = "authorityInfoAccess";
    /**
     * JSON key {@value}: accessMethod.
     */
    public static final String ACCESS_METHOD = "accessMethod";
    /**
     * JSON key {@value}: accessLocation, a GeneralName.
     */
    public static final String ACCESS_LOCATION = "accessLocation";

    private AuthorityInformationAccessSchema() {}

    /**
     * The fields of an AccessDescription.
     */
    @Getter
    @RequiredArgsConstructor
    public enum Field implements JsonSchemaField {
        /**
         * accessMethod: OCSP or caIssuers.
         */
        ACCESS_METHOD_FIELD(AuthorityInformationAccessSchema.ACCESS_METHOD),
        /**
         * accessLocation: where the service or certificates are.
         */
        ACCESS_LOCATION_FIELD(AuthorityInformationAccessSchema.ACCESS_LOCATION);

        private final String jsonName;
    }

    /**
     * Access methods, by JSON value and OID.
     */
    @Getter
    @RequiredArgsConstructor
    public enum Method implements EnumWithStringValue, JsonSchemaValue {
        /**
         * Online Certificate Status Protocol responder.
         */
        OCSP("ocsp", AccessDescription.id_ad_ocsp.getId(), "Online Certificate Status Protocol responder."),
        /**
         * Location of issuer certificates.
         */
        CA_ISSUERS("caIssuers", AccessDescription.id_ad_caIssuers.getId(), "Location of issuer certificates.");

        private final String jsonValue;
        private final String value;
        private final String description;

        /**
         * The access method's OID.
         * @return id-ad-ocsp or id-ad-caIssuers
         */
        public ASN1ObjectIdentifier oid() {
            return new ASN1ObjectIdentifier(value);
        }

        @Override
        public String asn1Value() {
            return value;
        }
    }

    /**
     * The extension's key in extensions JSON.
     */
    @Getter
    public enum RootField implements JsonSchemaField {
        /**
         * The Authority Information Access extension.
         */
        AUTHORITY_INFORMATION_ACCESS_FIELD(AuthorityInformationAccessSchema.AUTHORITY_INFORMATION_ACCESS,
                List.of(AuthorityInformationAccessSchema.AUTHORITY_INFO_ACCESS));

        private final String jsonName;
        private final List<String> aliases;

        RootField(String jsonName, List<String> aliases) {
            this.jsonName = jsonName;
            this.aliases = aliases;
        }
    }
}
