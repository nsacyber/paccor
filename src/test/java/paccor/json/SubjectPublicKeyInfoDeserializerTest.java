package paccor.json;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.util.encoders.Base64;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.exception.JsonException;
import paccor.tcg.credential.PublicKeyTraitTest;

public class SubjectPublicKeyInfoDeserializerTest {
    private static final SubjectPublicKeyInfo SPKI = PublicKeyTraitTest.PUBLIC_KEY_1;

    @Test
    void readsNamedFields() throws Exception {
        String json = "{\"algorithm\": \"" + SPKI.getAlgorithm().getAlgorithm().getId() + "\", "
                + "\"subjectPublicKey\": {\"base64\": \"" + Base64.toBase64String(SPKI.getPublicKeyData().getBytes()) + "\"}}";
        Assertions.assertEquals(SPKI, ObjectMapperFactory.fromJson(json, SubjectPublicKeyInfo.class));
    }

    @Test
    void readsDerString() throws Exception {
        String json = "\"" + Base64.toBase64String(SPKI.getEncoded()) + "\"";
        Assertions.assertEquals(SPKI, ObjectMapperFactory.fromJson(json, SubjectPublicKeyInfo.class));
    }

    @Test
    void missingFieldIsAnError() {
        Assertions.assertThrows(JsonException.class,
                () -> ObjectMapperFactory.fromJson("{\"algorithm\": \"1.2.840.10045.2.1\", \"other\": 1}", SubjectPublicKeyInfo.class));
    }
}
