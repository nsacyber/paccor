package paccor.json;

import java.io.IOException;
import java.util.Locale;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1Boolean;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.exc.JacksonIOException;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;

/**
 * Custom deserializer for the {@code ASN1Boolean} class.
 */
public class ASN1BooleanDeserializer extends ValueDeserializer<ASN1Boolean> {

    /**
     * Creates the deserializer.
     */
    public ASN1BooleanDeserializer() {
    }

    @Override
    public ASN1Boolean deserialize(JsonParser p, DeserializationContext context) throws JacksonException {
        JsonNode node = context.readTree(p);
        if (node.isBoolean()) {
            return ASN1Boolean.getInstance(node.asBoolean());
        }
        return Optional.of(node)
                .filter(JsonNode::isString)
                .map(text -> text.asString().trim().toLowerCase(Locale.ROOT))
                .filter(text -> text.equals("true") || text.equals("false"))
                .map(text -> ASN1Boolean.getInstance(text.equals("true")))
                .orElseThrow(() -> JacksonIOException.construct(new IOException(
                        "Expected true or false for an ASN1Boolean, not " + node)));
    }
}
