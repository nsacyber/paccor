package paccor.json;

import java.util.List;
import java.util.stream.IntStream;
import org.bouncycastle.asn1.DERIA5String;
import paccor.json.schema.AuthorityInformationAccessSchema;
import paccor.json.schema.JsonSchemaValue;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.GeneralName;
import paccor.tcg.credential.ASN1Utils;
import tools.jackson.databind.JsonNode;

/**
 * Reads the Authority Information Access extension (RFC 5280) from extensions JSON.
 */
public final class AuthorityInformationAccessJson {
    private AuthorityInformationAccessJson() {}

    /**
     * Reads the access descriptions.
     * @param root a JSON array of access descriptions, possibly null
     * @return the extension value; empty for null
     * @throws IllegalArgumentException if the input is not a list, or an entry lacks its method or location
     */
    public static AuthorityInformationAccess read(JsonNode root) {
        List<JsonNode> entries = JsonUtils.entries(root, "Authority Information Access");
        List<AccessDescription> elements = IntStream.range(0, entries.size())
                .mapToObj(index -> accessDescription(entries.get(index), "Authority Information Access entry " + (index + 1)))
                .toList();
        return AuthorityInformationAccess.getInstance(new DERSequence(ASN1Utils.toASN1EncodableVector(elements)));
    }

    private static AccessDescription accessDescription(JsonNode node, String what) {
        String methodText = JsonUtils.requiredText(node, AuthorityInformationAccessSchema.Field.ACCESS_METHOD_FIELD, what);
        String locationText = JsonUtils.requiredText(node, AuthorityInformationAccessSchema.Field.ACCESS_LOCATION_FIELD, what);
        AuthorityInformationAccessSchema.Method method =
                JsonSchemaValue.lookup(methodText, AuthorityInformationAccessSchema.Method.class);
        return new AccessDescription(method.oid(), toGeneralName(locationText));
    }

    private static GeneralName toGeneralName(String locationText) {
        try {
            return new GeneralName(new X500Name(locationText));
        } catch (IllegalArgumentException e) {
            return new GeneralName(GeneralName.uniformResourceIdentifier, new DERIA5String(locationText));
        }
    }
}
