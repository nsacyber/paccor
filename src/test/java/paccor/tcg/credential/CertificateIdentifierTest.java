package paccor.tcg.credential;

import org.bouncycastle.util.encoders.Base64;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.normalization.HexNormalizer;

/**
 * Tests how a certificate identifier is described in messages.
 */
class CertificateIdentifierTest {

    @Test
    void describesIssuerSerialAndHash() {
        String description = CertificateIdentifierTraitTest.CI_1.describe();

        Assertions.assertTrue(description.startsWith("issuer CN=Issuer A, serial a1f9; "), description);
        Assertions.assertTrue(description.contains(CertificateIdentifierTraitTest.CI_1_HASHED_CI_HASHALG.getId()), description);
        Assertions.assertTrue(description.endsWith(" hash " + HexNormalizer.toHexString(
                Base64.decode(CertificateIdentifierTraitTest.CI_1_HASHED_CI_HASHVALUE_B64))), description);
    }

    @Test
    void describesEitherFormAlone() {
        Assertions.assertEquals("issuer CN=Issuer A, serial a1f9", CertificateIdentifier.builder()
                .genericCertIdentifier(CertificateIdentifierTraitTest.CI_1_GENERIC_CI).build().describe());
        Assertions.assertTrue(CertificateIdentifier.builder()
                .hashedCertIdentifier(CertificateIdentifierTraitTest.CI_1_HASHED_CI).build().describe().contains(" hash "));
        Assertions.assertEquals("no identifier", new CertificateIdentifier().describe());
    }
}
