package paccor.normalization.pci;

import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERUTF8String;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.tcg.credential.TCGObjectIdentifier;

class PcieVpdTranslatorTest {
    private final PcieVpdTranslator translator = new PcieVpdTranslator();

    @Test
    void dropsVpdFromManufacturerModelAndSerial() {
        Assertions.assertEquals("8086:8086:", translate(TCGObjectIdentifier.tcgTrCatComponentManufacturer, "8086:8086:Intel Corp"));
        Assertions.assertEquals("1533:0000:", translate(TCGObjectIdentifier.tcgTrCatComponentModel, "1533:0000:PN-123"));
        Assertions.assertEquals("0011223344556677:", translate(TCGObjectIdentifier.tcgTrCatComponentSerial, "0011223344556677:SN-9"));
        Assertions.assertEquals("8086:8086:", translate(TCGObjectIdentifier.tcgTrCatComponentManufacturer, "8086:8086:"));
    }

    @Test
    void leavesValuesWithTheWrongFieldCountUnchanged() {
        Assertions.assertEquals("8086", translate(TCGObjectIdentifier.tcgTrCatComponentManufacturer, "8086"));
        Assertions.assertEquals("a:b:c", translate(TCGObjectIdentifier.tcgTrCatComponentSerial, "a:b:c"));
    }

    @Test
    void appliesOnlyToPcieManufacturerModelAndSerial() {
        Assertions.assertTrue(translator.supports(null, TCGObjectIdentifier.tcgTrCatComponentModel,
                TCGObjectIdentifier.tcgRegistryComponentClassPcie));
        Assertions.assertFalse(translator.supports(null, TCGObjectIdentifier.tcgTrCatComponentRevision,
                TCGObjectIdentifier.tcgRegistryComponentClassPcie));
        Assertions.assertFalse(translator.supports(null, TCGObjectIdentifier.tcgTrCatComponentModel,
                TCGObjectIdentifier.tcgRegistryComponentClassTcg));
        DEROctetString notText = new DEROctetString(new byte[] {1});
        Assertions.assertSame(notText, translator.translate(null, TCGObjectIdentifier.tcgTrCatComponentModel,
                TCGObjectIdentifier.tcgRegistryComponentClassPcie, notText));
    }

    private String translate(org.bouncycastle.asn1.ASN1ObjectIdentifier category, String value) {
        ASN1Object translated = translator.translate(null, category, TCGObjectIdentifier.tcgRegistryComponentClassPcie,
                new DERUTF8String(value));
        return ((ASN1UTF8String) translated).getString();
    }
}
