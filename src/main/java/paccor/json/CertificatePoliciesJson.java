package paccor.json;

import java.util.List;
import java.util.stream.IntStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.asn1.x509.PolicyQualifierInfo;
import org.bouncycastle.asn1.x509.UserNotice;
import paccor.json.schema.CertificatePoliciesSchema;
import paccor.json.schema.JsonSchemaValue;
import paccor.tcg.credential.ASN1Utils;
import tools.jackson.databind.JsonNode;

/**
 * Reads the Certificate Policies extension (RFC 5280) from extensions JSON.
 */
public final class CertificatePoliciesJson {
    private CertificatePoliciesJson() {}

    /**
     * Reads the policies.
     * @param root a JSON array of policies, possibly null
     * @return the extension value
     */
    public static CertificatePolicies read(JsonNode root) {
        List<JsonNode> entries = JsonUtils.entries(root, "Certificate Policies");
        List<PolicyInformation> policies = IntStream.range(0, entries.size())
                .mapToObj(index -> readPolicyInformation(entries.get(index), "Certificate policy " + (index + 1)))
                .toList();
        return CertificatePolicies.getInstance(new DERSequence(ASN1Utils.toASN1EncodableVector(policies)));
    }

    private static PolicyInformation readPolicyInformation(JsonNode node, String what) {
        ASN1ObjectIdentifier oid = new ASN1ObjectIdentifier(
                JsonUtils.requiredText(node, CertificatePoliciesSchema.PolicyField.POLICY_IDENTIFIER_FIELD, what));
        List<JsonNode> entries = JsonUtils.get(node, false, CertificatePoliciesSchema.PolicyField.POLICY_QUALIFIERS_FIELD)
                .map(qualifiers -> JsonUtils.entries(qualifiers, what + " qualifiers"))
                .orElse(List.of());
        List<PolicyQualifierInfo> qualifiers = IntStream.range(0, entries.size())
                .mapToObj(index -> readPolicyQualifier(entries.get(index), what + " qualifier " + (index + 1)))
                .toList();
        return new PolicyInformation(oid, new DERSequence(ASN1Utils.toASN1EncodableVector(qualifiers)));
    }

    private static PolicyQualifierInfo readPolicyQualifier(JsonNode node, String what) {
        CertificatePoliciesSchema.Qualifier qualifier = JsonSchemaValue.lookup(
                JsonUtils.requiredText(node, CertificatePoliciesSchema.QualifierField.POLICY_QUALIFIER_ID_FIELD, what),
                CertificatePoliciesSchema.Qualifier.class);
        String qualifierValue = JsonUtils.requiredText(node, CertificatePoliciesSchema.QualifierField.QUALIFIER_FIELD, what);
        return switch (qualifier) {
            case CPS -> new PolicyQualifierInfo(qualifier.oid(), new DERIA5String(qualifierValue));
            case USER_NOTICE -> new PolicyQualifierInfo(qualifier.oid(), new UserNotice(null, qualifierValue));
        };
    }
}
