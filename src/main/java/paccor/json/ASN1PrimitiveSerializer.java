package paccor.json;

import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1String;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.ValueSerializer;

/**
 * Writes an ASN.1 primitive in the JSON form its deserializer reads.
 */
public class ASN1PrimitiveSerializer extends ValueSerializer<ASN1Primitive> {
    /**
     * Property that holds the number of unused bits of a bit string, when there are any.
     */
    public static final String PAD_BITS = "padBits";

    private static final ASN1ObjectSerializer DER = new ASN1ObjectSerializer();

    /**
     * Creates the serializer.
     */
    public ASN1PrimitiveSerializer() {
    }

    @Override
    public void serialize(ASN1Primitive value, JsonGenerator gen, SerializationContext context) throws JacksonException {
        switch (value) {
            case null -> gen.writeNull();
            case ASN1Boolean bool -> gen.writeBoolean(bool.isTrue());
            case ASN1Integer integer -> gen.writeNumber(integer.getValue());
            case ASN1ObjectIdentifier oid -> gen.writeString(oid.getId());
            case ASN1GeneralizedTime time -> gen.writeString(time.getTimeString());
            case ASN1OctetString octets -> writeBinary(gen, octets.getOctets(), 0);
            case ASN1BitString bits -> writeBinary(gen, bits.getBytes(), bits.getPadBits());
            case ASN1String string -> gen.writeString(string.getString());
            default -> DER.serialize(value, gen, context);
        }
    }

    private static void writeBinary(JsonGenerator gen, byte[] data, int padBits) {
        gen.writeStartObject();
        gen.writeBinaryProperty("base64", data);
        if (padBits != 0) {
            gen.writeNumberProperty(PAD_BITS, padBits);
        }
        gen.writeEndObject();
    }
}
