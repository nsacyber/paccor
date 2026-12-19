package paccor.json;

import java.math.BigInteger;
import java.util.Base64;
import java.util.List;
import org.bouncycastle.asn1.ASN1BMPString;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1GeneralString;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1NumericString;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1PrintableString;
import org.bouncycastle.asn1.ASN1T61String;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.ASN1VisibleString;
import org.bouncycastle.asn1.DERBMPString;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERGeneralString;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERNumericString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERT61String;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.DERVisibleString;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

/**
 * Tests that ASN.1 primitives written by paccor's mapper read back as the same values, and that booleans read only
 * true or false.
 */
public class ASN1PrimitiveJsonTest {
    private static final ObjectMapper MAPPER = ObjectMapperFactory.get();

    private record Sample(ASN1Primitive value, Class<? extends ASN1Primitive> type) {
    }

    /**
     * Each primitive reads back unchanged.
     */
    @Test
    void primitivesRoundTrip() {
        List<Sample> samples = List.of(
                new Sample(ASN1Boolean.TRUE, ASN1Boolean.class),
                new Sample(new ASN1Integer(1), ASN1Integer.class),
                new Sample(new ASN1Integer(new BigInteger("-123456789012345678901234567890")), ASN1Integer.class),
                new Sample(new ASN1ObjectIdentifier("2.23.133.18.3.4"), ASN1ObjectIdentifier.class),
                new Sample(new DEROctetString(Base64.getDecoder().decode("DEADBEEF")), ASN1OctetString.class),
                new Sample(new DERBitString(new byte[] {(byte) 0xA8}, 3), ASN1BitString.class),
                new Sample(new ASN1GeneralizedTime("20250101120000Z"), ASN1GeneralizedTime.class),
                new Sample(new DERUTF8String("Acme Ü"), ASN1UTF8String.class),
                new Sample(new DERIA5String("https://example.com"), ASN1IA5String.class),
                new Sample(new DERPrintableString("Acme"), ASN1PrintableString.class),
                new Sample(new DERBMPString("Acme"), ASN1BMPString.class),
                new Sample(new DERVisibleString("Acme"), ASN1VisibleString.class),
                new Sample(new DERNumericString("12345"), ASN1NumericString.class),
                new Sample(new DERT61String("Acme"), ASN1T61String.class),
                new Sample(new DERGeneralString("Acme"), ASN1GeneralString.class));
        samples.forEach(sample -> {
            String json = MAPPER.writeValueAsString(sample.value());
            Assertions.assertEquals(sample.value(), MAPPER.readValue(json, sample.type()), json);
        });
    }

    /**
     * True or false, in any case and with surrounding space, reads as a boolean.
     * @param text the JSON text
     */
    @ParameterizedTest
    @ValueSource(strings = {"\"true\"", "\"TRUE\"", "\" false \"", "true", "false"})
    void booleanTextReads(String text) {
        Assertions.assertEquals(text.toLowerCase().contains("true") ? ASN1Boolean.TRUE : ASN1Boolean.FALSE,
                MAPPER.readValue(text, ASN1Boolean.class));
    }

    /**
     * Any other text is an error.
     * @param text the JSON text
     */
    @ParameterizedTest
    @ValueSource(strings = {"\"yes\"", "\"1\"", "\"ture\"", "\"\"", "1"})
    void otherBooleanTextFails(String text) {
        Assertions.assertThrows(JacksonException.class, () -> MAPPER.readValue(text, ASN1Boolean.class));
    }

    /**
     * padBits may be a number or a string of digits; anything else, or a number outside 0 to 7, fails instead of
     * being read as 0.
     */
    @Test
    public void bitStringPadBitsIsReadOrRejected() {
        DERBitString expected = new DERBitString(new byte[] {(byte) 0xA8}, 3);
        Assertions.assertEquals(expected, MAPPER.readValue("{\"base64\": \"qA==\", \"padBits\": 3}", ASN1BitString.class));
        Assertions.assertEquals(expected, MAPPER.readValue("{\"base64\": \"qA==\", \"padBits\": \"3\"}", ASN1BitString.class));
        for (String padBits : List.of("\"three\"", "3.5", "8", "-1", "true")) {
            Assertions.assertThrows(JacksonException.class, () -> MAPPER.readValue(
                    "{\"base64\": \"qA==\", \"padBits\": " + padBits + "}", ASN1BitString.class), padBits);
        }
    }
}
