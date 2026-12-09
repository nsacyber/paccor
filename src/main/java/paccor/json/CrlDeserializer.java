package paccor.json;

import org.bouncycastle.asn1.x509.CRLDistPoint;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;

/**
 * Reads the CRL Distribution Points extension from extensions JSON.
 */
public class CrlDeserializer extends ValueDeserializer<CRLDistPoint> {

    /**
     * Creates the deserializer.
     */
    public CrlDeserializer() {
    }

    @Override
    public CRLDistPoint deserialize(JsonParser p, DeserializationContext context) throws JacksonException {
        JsonNode node = context.readTree(p);
        return CrlDistributionPointsJson.read(node);
    }
}
