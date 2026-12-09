package paccor.json;

import java.io.IOException;
import org.bouncycastle.asn1.ASN1Primitive;
import paccor.tcg.credential.TCGCredentialType;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.exc.JacksonIOException;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;

/**
 * Reads the tcgCredentialType attribute from JSON: its DER encoding as hex or Base64 text.
 */
public class TCGCredentialTypeDeserializer extends ValueDeserializer<TCGCredentialType> {

    /**
     * Creates the deserializer.
     */
    public TCGCredentialTypeDeserializer() {
    }

    @Override
    public TCGCredentialType deserialize(JsonParser p, DeserializationContext context) throws JacksonException {
        JsonNode node = context.readTree(p);
        if (node == null || node.isNull()) {
            return null;
        }
        byte[] data = JsonUtils.bytesFromTextualNode(node)
                .orElseThrow(() -> JacksonIOException.construct(new IOException("Unexpected JSON format for TCGCredentialType: " + node)));
        try {
            ASN1Primitive primitive = ASN1Primitive.fromByteArray(data);
            return TCGCredentialType.getInstance(primitive);
        } catch (IOException e) {
            throw JacksonIOException.construct(e);
        }
    }
}
