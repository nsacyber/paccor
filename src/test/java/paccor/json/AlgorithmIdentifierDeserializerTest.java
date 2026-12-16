package paccor.json;

import java.io.IOException;
import java.util.Base64;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

/**
 * Tests AlgorithmIdentifier deserialization.
 */
public class AlgorithmIdentifierDeserializerTest {
    private static final ObjectMapper MAPPER = ObjectMapperFactory.get();

    /**
     * A bare OID, as text or as {"oid": ...}, reads with no parameters.
     */
    @Test
    void bareOidReads() {
        AlgorithmIdentifier expected = new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption);
        Assertions.assertEquals(expected, MAPPER.readValue("\"1.2.840.113549.1.1.11\"", AlgorithmIdentifier.class));
        Assertions.assertEquals(expected, MAPPER.readValue("{\"oid\": \"1.2.840.113549.1.1.11\"}", AlgorithmIdentifier.class));
    }

    /**
     * Parameters of any ASN.1 type read: NULL, and the curve OID of an EC public key.
     * @throws IOException if the curve OID cannot be encoded
     */
    @Test
    void parametersOfAnyTypeRead() throws IOException {
        Assertions.assertEquals(new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE),
                MAPPER.readValue("{\"algorithm\": \"1.2.840.113549.1.1.11\", \"parameters\": \"BQA=\"}", AlgorithmIdentifier.class));
        String curve = Base64.getEncoder().encodeToString(SECObjectIdentifiers.secp384r1.getEncoded());
        Assertions.assertEquals(new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, SECObjectIdentifiers.secp384r1),
                MAPPER.readValue("{\"algorithm\": \"1.2.840.10045.2.1\", \"parameters\": {\"base64\": \"" + curve + "\"}}",
                        AlgorithmIdentifier.class));
    }

    /**
     * Parameters that are given but cannot be read fail.
     * @param json the JSON
     */
    @ParameterizedTest
    @ValueSource(strings = {
            "{\"algorithm\": \"1.2.840.113549.1.1.11\", \"parameters\": \"not DER!\"}",
            "{\"algorithm\": \"1.2.840.113549.1.1.11\", \"parameters\": {\"base64\": \"MAM=\"}}",
            "{\"parameters\": \"BQA=\"}"})
    void unreadableInputFails(String json) {
        Assertions.assertThrows(JacksonException.class, () -> MAPPER.readValue(json, AlgorithmIdentifier.class));
    }

    /**
     * An OID that is given must be readable. Empty text or an object without one is an error.
     * @param json the JSON
     */
    @ParameterizedTest
    @ValueSource(strings = {"\"\"", "\"  \"", "{}", "{\"oid\": \"\"}"})
    void emptyOidFails(String json) {
        Assertions.assertThrows(JacksonException.class, () -> MAPPER.readValue(json, ASN1ObjectIdentifier.class));
    }
}
