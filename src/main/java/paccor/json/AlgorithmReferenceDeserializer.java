package paccor.json;

import java.io.IOException;
import java.util.Optional;
import paccor.crypto.AlgorithmReference;
import paccor.crypto.AlgorithmRegistry;
import paccor.normalization.HexNormalizer;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.exc.JacksonIOException;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;

/**
 * Reads an algorithm entry: a name string, or an AlgorithmId object {@code {"registry": "COSE", "value": -35}}.
 */
public class AlgorithmReferenceDeserializer extends ValueDeserializer<AlgorithmReference> {

    /**
     * Creates the deserializer.
     */
    public AlgorithmReferenceDeserializer() {
    }

    @Override
    public AlgorithmReference deserialize(JsonParser p, DeserializationContext context) throws JacksonException {
        return read(context.readTree(p));
    }

    private static AlgorithmReference read(JsonNode node) {
        if (node != null && node.isString()) {
            return new AlgorithmReference.Named(node.asString());
        }
        return registered(node);
    }

    private static AlgorithmReference.Registered registered(JsonNode node) {
        if (node == null || !node.isObject()) {
            throw failure("Expected an algorithm name or an AlgorithmId object with registry and value.");
        }
        node.propertyNames().stream()
                .filter(field -> !field.equals("registry") && !field.equals("value"))
                .findFirst()
                .ifPresent(field -> {
                    throw failure("Unexpected field in AlgorithmId: " + field);
                });
        AlgorithmRegistry registry = scalar(node, "registry")
                .flatMap(AlgorithmRegistry::parse)
                .orElseThrow(() -> failure("Unknown or missing algorithm registry: " + node.get("registry")));
        int value = scalar(node, "value")
                .flatMap(HexNormalizer::parseIntOrPrefixedHex)
                .orElseThrow(() -> failure("Missing or invalid algorithm value: " + node.get("value")));
        return new AlgorithmReference.Registered(registry, value);
    }

    /**
     * A string or integer field as text; protobuf JSON allows a number in either form.
     */
    private static Optional<String> scalar(JsonNode node, String field) {
        return Optional.ofNullable(node.get(field))
                .filter(value -> value.isString() || value.isIntegralNumber())
                .map(JsonNode::asString);
    }

    private static JacksonIOException failure(String message) {
        return JacksonIOException.construct(new IOException(message));
    }
}
