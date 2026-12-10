package paccor.json;

import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;

/**
 * Reads a components JSON file (hardware manifest).
 */
public class HardwareManifestDeserializer extends ValueDeserializer<HardwareManifestJsonHelper> {

    /**
     * Creates the deserializer.
     */
    public HardwareManifestDeserializer() {
    }

    @Override
    public HardwareManifestJsonHelper deserialize(JsonParser p, DeserializationContext context) throws JacksonException {
        JsonNode node = context.readTree(p);
        return HardwareManifestJsonHelper.fromJsonNode(node);
    }

}
