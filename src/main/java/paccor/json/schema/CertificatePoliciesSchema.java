package paccor.json.schema;

import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.PolicyQualifierId;
import paccor.tcg.credential.EnumWithStringValue;

/**
 * JSON keys of the Certificate Policies extension in extensions JSON (RFC 5280):
 * <pre>{@code
 * certificatePolicies ::= SEQUENCE SIZE (1..MAX) OF PolicyInformation
 *
 * PolicyInformation ::= SEQUENCE {
 *      policyIdentifier   CertPolicyId,
 *      policyQualifiers   SEQUENCE SIZE (1..MAX) OF
 *                              PolicyQualifierInfo OPTIONAL }
 *
 * PolicyQualifierInfo ::= SEQUENCE {
 *      policyQualifierId  PolicyQualifierId,
 *      qualifier          ANY DEFINED BY policyQualifierId }
 * }</pre>
 */
public final class CertificatePoliciesSchema {
    /**
     * JSON key {@value}: the extension.
     */
    public static final String CERTIFICATE_POLICIES = "certificatePolicies";
    /**
     * JSON key {@value}: policyIdentifier, the policy's OID.
     */
    public static final String POLICY_IDENTIFIER = "policyIdentifier";
    /**
     * JSON key {@value}: policyQualifiers.
     */
    public static final String POLICY_QUALIFIERS = "policyQualifiers";
    /**
     * JSON key {@value}: policyQualifierId.
     */
    public static final String POLICY_QUALIFIER_ID = "policyQualifierId";
    /**
     * JSON key {@value}: the qualifier.
     */
    public static final String QUALIFIER = "qualifier";

    private CertificatePoliciesSchema() {}

    /**
     * The fields of a PolicyInformation.
     */
    @Getter
    @RequiredArgsConstructor
    public enum PolicyField implements JsonSchemaField {
        /**
         * policyIdentifier: the policy's OID.
         */
        POLICY_IDENTIFIER_FIELD(CertificatePoliciesSchema.POLICY_IDENTIFIER),
        /**
         * policyQualifiers: the policy's qualifiers.
         */
        POLICY_QUALIFIERS_FIELD(CertificatePoliciesSchema.POLICY_QUALIFIERS);

        private final String jsonName;
    }

    /**
     * The fields of a PolicyQualifierInfo.
     */
    @Getter
    @RequiredArgsConstructor
    public enum QualifierField implements JsonSchemaField {
        /**
         * policyQualifierId: CPS or userNotice.
         */
        POLICY_QUALIFIER_ID_FIELD(CertificatePoliciesSchema.POLICY_QUALIFIER_ID),
        /**
         * The qualifier: a CPS URI or user notice text.
         */
        QUALIFIER_FIELD(CertificatePoliciesSchema.QUALIFIER);

        private final String jsonName;
    }

    /**
     * Policy qualifier types, by JSON value and OID.
     */
    @Getter
    @RequiredArgsConstructor
    public enum Qualifier implements EnumWithStringValue, JsonSchemaValue {
        /**
         * Certification Practice Statement URI.
         */
        CPS("cps", PolicyQualifierId.id_qt_cps.getId(), "Certification Practice Statement URI."),
        /**
         * User notice text.
         */
        USER_NOTICE("userNotice", PolicyQualifierId.id_qt_unotice.getId(), "User notice text.");

        private final String jsonValue;
        private final String value;
        private final String description;

        /**
         * The qualifier type's OID.
         * @return id-qt-cps or id-qt-unotice
         */
        public ASN1ObjectIdentifier oid() {
            return new ASN1ObjectIdentifier(value);
        }

        @Override
        public String asn1Value() {
            return value;
        }
    }
}
