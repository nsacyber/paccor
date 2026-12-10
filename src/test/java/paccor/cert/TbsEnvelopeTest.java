package paccor.cert;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.json.ObjectMapperFactory;

class TbsEnvelopeTest {
    @Test
    void kindIsWrittenAsKind() throws Exception {
        String json = ObjectMapperFactory.get().writeValueAsString(TbsEnvelope.builder().kind(CertKind.PKC).build());
        Assertions.assertTrue(json.contains("\"kind\":\"PKC\""), json);
        Assertions.assertFalse(json.contains("\"type\""), json);
    }

    @Test
    void envelopesWrittenWithTypeAreStillRead() throws Exception {
        Assertions.assertEquals(CertKind.AC, ObjectMapperFactory.fromJson("{\"type\": \"AC\", \"tbsDerB64\": \"MAA=\"}", TbsEnvelope.class).getKind());
        Assertions.assertEquals(CertKind.PKC, ObjectMapperFactory.fromJson("{\"kind\": \"PKC\"}", TbsEnvelope.class).getKind());
    }
}
