package paccor.json;

import paccor.tcg.credential.TBBSecurityAssertions;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.ValueSerializer;

/**
 * Writes TBBSecurityAssertions as the Base64 DER of {@link TBBSecurityAssertions#toLosslessForm()}, so a version 2.0
 * value keeps its traits when it is read back.
 */
public class TBBSecurityAssertionsSerializer extends ValueSerializer<TBBSecurityAssertions> {
    private final ASN1ObjectSerializer der = new ASN1ObjectSerializer();

    /**
     * Creates the serializer.
     */
    public TBBSecurityAssertionsSerializer() {
    }

    @Override
    public void serialize(TBBSecurityAssertions value, JsonGenerator gen, SerializationContext context) throws JacksonException {
        der.serialize(value == null ? null : value.toLosslessForm(), gen, context);
    }
}
