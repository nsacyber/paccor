package paccor.json;

import java.io.IOException;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.DERBitString;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.exc.JacksonIOException;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;

/**
 * Custom {@code ValueDeserializer} for the {@code ASN1BitString} class.
 */
public class ASN1BitStringDeserializer extends ValueDeserializer<ASN1BitString> {

    /**
     * Creates the deserializer.
     */
    public ASN1BitStringDeserializer() {
    }

    @Override
    public ASN1BitString deserialize(JsonParser p, DeserializationContext context) throws JacksonException {
        JsonNode node = context.readTree(p);
        if (node == null || node.isNull()) return null;

        Optional<byte[]> data = JsonUtils.handleBinaryFormat(node);
        if (data.isPresent()) {
            int padBits = JsonUtils.get(node, false, ASN1PrimitiveSerializer.PAD_BITS)
                    .filter(value -> !value.isNull())
                    .map(ASN1BitStringDeserializer::padBits)
                    .orElse(0);
            try {
                return new DERBitString(data.get(), padBits);
            } catch (IllegalArgumentException e) {
                throw JacksonIOException.construct(new IOException("Invalid ASN1BitString: " + e.getMessage(), e));
            }
        }

        throw JacksonIOException.construct(new IOException("Unexpected JSON for ASN1BitString: " + node));
    }

    /**
     * The number of unused bits: a JSON integer or a string of decimal digits. BouncyCastle checks it is 0 to 7.
     */
    private static int padBits(JsonNode value) {
        if (value.isInt()) {
            return value.asInt();
        }
        if (value.isString()) {
            try {
                return Integer.parseInt(value.asString().trim());
            } catch (NumberFormatException e) {
                // reported below
            }
        }
        throw JacksonIOException.construct(new IOException("Invalid ASN1BitString " + ASN1PrimitiveSerializer.PAD_BITS
                + ": " + value + "; expected a number from 0 to 7"));
    }
}
