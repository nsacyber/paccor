package paccor.json;

import java.io.IOException;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.exc.JacksonIOException;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;

/**
 * Custom {@code ValueDeserializer} for the {@code AlgorithmIdentifier} class.
 */
public class AlgorithmIdentifierDeserializer extends ValueDeserializer<AlgorithmIdentifier> {

    /**
     * Creates the deserializer.
     */
    public AlgorithmIdentifierDeserializer() {
    }

    @Override
    public AlgorithmIdentifier deserialize(JsonParser p, DeserializationContext context) throws JacksonException {
        JsonNode node = context.readTree(p);
        if (node == null || node.isNull()) {
            return null;
        }

        // A bare OID, as a string or {"oid": ...}
        if (node.isString() || JsonUtils.get(node, false, "oid").isPresent()) {
            return new AlgorithmIdentifier(context.readTreeAsValue(node, ASN1ObjectIdentifier.class));
        }

        // Look for keys based on RFC5280
        ASN1ObjectIdentifier algorithm = JsonUtils.get(node, false, "algorithm")
                .flatMap(JsonUtils::trimmedIfText)
                .map(ASN1ObjectIdentifier::new)
                .orElseThrow(() -> JacksonIOException.construct(new IOException("Unexpected JSON format for AlgorithmIdentifier: " + node)));
        ASN1Primitive parameters = JsonUtils.get(node, false, "parameters")
                .filter(value -> !value.isNull())
                .map(AlgorithmIdentifierDeserializer::parameters)
                .orElse(null);
        return new AlgorithmIdentifier(algorithm, parameters);
    }

    /**
     * Reads parameters given as hex or Base64 DER of any ASN.1 type, such as NULL, a curve OID or a sequence.
     */
    private static ASN1Primitive parameters(JsonNode node) {
        byte[] der = JsonUtils.handleBinaryFormat(node)
                .orElseThrow(() -> JacksonIOException.construct(new IOException("AlgorithmIdentifier parameters are not hex or Base64 DER: " + node)));
        try {
            return ASN1Primitive.fromByteArray(der);
        } catch (IOException | IllegalArgumentException e) {
            throw JacksonIOException.construct(new IOException("AlgorithmIdentifier parameters are not DER: " + e.getMessage(), e));
        }
    }
}
