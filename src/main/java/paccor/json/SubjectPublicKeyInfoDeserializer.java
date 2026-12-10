package paccor.json;

import java.io.IOException;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.exc.JacksonIOException;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;

/**
 * Reads a SubjectPublicKeyInfo from either:
 * <ul>
 *     <li>a string holding the DER encoding (hex or base64), or</li>
 *     <li>an object with the RFC 5280 field names {@code algorithm} and {@code subjectPublicKey}.</li>
 * </ul>
 */
public class SubjectPublicKeyInfoDeserializer extends ValueDeserializer<SubjectPublicKeyInfo> {

    /**
     * Creates the deserializer.
     */
    public SubjectPublicKeyInfoDeserializer() {
    }

    static final String ALGORITHM_FIELD = "algorithm";
    static final String SUBJECT_PUBLIC_KEY_FIELD = "subjectPublicKey";

    @Override
    public SubjectPublicKeyInfo deserialize(JsonParser p, DeserializationContext context) throws JacksonException {
        JsonNode node = context.readTree(p);

        if (node.isString()) {
            return JsonUtils.bytesFromTextualNode(node)
                    .map(SubjectPublicKeyInfo::getInstance)
                    .orElseThrow(() -> unexpected("the string is not hex or base64 DER"));
        }

        if (node.isObject()) {
            Optional<AlgorithmIdentifier> algId = JsonUtils.get(node, false, ALGORITHM_FIELD)
                    .map(n -> context.readTreeAsValue(n, AlgorithmIdentifier.class));
            Optional<ASN1BitString> keyData = JsonUtils.get(node, false, SUBJECT_PUBLIC_KEY_FIELD)
                    .map(n -> context.readTreeAsValue(n, ASN1BitString.class));
            if (algId.isPresent() && keyData.isPresent()) {
                return new SubjectPublicKeyInfo(algId.get(), keyData.get());
            }
            throw unexpected("an object needs \"" + ALGORITHM_FIELD + "\" and \"" + SUBJECT_PUBLIC_KEY_FIELD + "\"");
        }

        throw unexpected("expected a DER string or an object");
    }

    private static JacksonIOException unexpected(String reason) {
        return JacksonIOException.construct(new IOException("Unexpected JSON format for SubjectPublicKeyInfo: " + reason));
    }
}
