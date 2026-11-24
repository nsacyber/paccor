package paccor.tcg.credential;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.Extension;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

class OidNamesTest {
    @Test
    void namesComeFromTcgThenExtensionThenX500Constants() {
        Assertions.assertEquals("tcgTrCatComponentRevision", OidNames.name(TCGObjectIdentifier.tcgTrCatComponentRevision).orElseThrow());
        Assertions.assertEquals("subjectAlternativeName", OidNames.name(Extension.subjectAlternativeName).orElseThrow());
        Assertions.assertEquals("CN", OidNames.name(BCStyle.CN).orElseThrow());
        Assertions.assertTrue(OidNames.name(new ASN1ObjectIdentifier("1.2.3.4.5.6.7")).isEmpty());
        Assertions.assertTrue(OidNames.name(null).isEmpty());
    }

    @Test
    void describeIncludesTheOid() {
        Assertions.assertEquals("tcgAtPlatformConfigurationV3 (2.23.133.5.1.7.3)",
                OidNames.describe(TCGObjectIdentifier.tcgAtPlatformConfigurationV3));
        Assertions.assertEquals("1.2.3.4.5.6.7", OidNames.describe(new ASN1ObjectIdentifier("1.2.3.4.5.6.7")));
        Assertions.assertEquals("?", OidNames.describe(null));
    }

    @Test
    void fromNameAcceptsTcgNamesCaseInsensitivelyAndDottedOids() {
        Assertions.assertEquals(TCGObjectIdentifier.tcgTrCatComponentRevision, OidNames.fromName("TCGTRCATCOMPONENTREVISION").orElseThrow());
        Assertions.assertEquals(TCGObjectIdentifier.tcgTrCatComponentRevision, OidNames.fromName(" tcgTrCatComponentRevision ").orElseThrow());
        Assertions.assertEquals(new ASN1ObjectIdentifier("2.23.133.18.2.13"), OidNames.fromName("2.23.133.18.2.13").orElseThrow());
        Assertions.assertTrue(OidNames.fromName("noSuchName").isEmpty());
        Assertions.assertTrue(OidNames.fromName("").isEmpty());
        Assertions.assertTrue(OidNames.fromName(null).isEmpty());
    }

    @Test
    void displayStringsAreReadable() {
        Assertions.assertEquals("abc", ASN1Utils.toDisplayString(new org.bouncycastle.asn1.DERUTF8String("abc")));
        Assertions.assertEquals("0a0b", ASN1Utils.toDisplayString(new org.bouncycastle.asn1.DEROctetString(new byte[] {10, 11})));
        Assertions.assertEquals("true", ASN1Utils.toDisplayString(org.bouncycastle.asn1.ASN1Boolean.TRUE));
        Assertions.assertEquals("7", ASN1Utils.toDisplayString(new org.bouncycastle.asn1.ASN1Integer(7)));
        Assertions.assertEquals("", ASN1Utils.toDisplayString(null));
    }
}
