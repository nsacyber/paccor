package paccor.json;

import paccor.cli.pv.DateConverter;
import java.io.IOException;
import java.text.ParseException;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.exc.JacksonIOException;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;

/**
 * Custom deserializer for the {@code ASN1GeneralizedTime} class.
 */
public class ASN1GeneralizedTimeDeserializer extends ValueDeserializer<ASN1GeneralizedTime> {

    /**
     * Creates the deserializer.
     */
    public ASN1GeneralizedTimeDeserializer() {
    }

    @Override
    public ASN1GeneralizedTime deserialize(JsonParser p, DeserializationContext context) throws JacksonException {
        JsonNode node = context.readTree(p);
        if (node.isString()) {
            String text = node.asString().trim();
            return DateConverter.dateFromJsonSafe(text)
                    .map(ASN1GeneralizedTime::new)
                    .or(() -> generalizedTime(text))
                    .orElseThrow(() -> JacksonIOException.construct(new IOException("Not a valid " + DateConverter.DATE_FORMAT
                            + " date or GeneralizedTime for ASN1GeneralizedTime: " + text)));
        }

        // Handle other cases or throw an exception if the format is unexpected
        throw JacksonIOException.construct(new IOException("Unexpected JSON format for ASN1GeneralizedTime"));
    }

    /**
     * Reads the GeneralizedTime text {@link ASN1PrimitiveSerializer} writes, such as 20250101000000Z.
     */
    private static Optional<ASN1GeneralizedTime> generalizedTime(String text) {
        try {
            ASN1GeneralizedTime time = new ASN1GeneralizedTime(text);
            time.getDate();
            return Optional.of(time);
        } catch (IllegalArgumentException | ParseException e) {
            return Optional.empty();
        }
    }
}
