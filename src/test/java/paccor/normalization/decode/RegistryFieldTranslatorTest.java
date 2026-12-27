package paccor.normalization.decode;

import java.util.HexFormat;
import java.util.List;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERUTF8String;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.tcg.credential.ComponentClassTrait;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TraitMap;
import paccor.tcg.credential.UTF8StringTrait;
import paccor.validator.ComponentMatcher;

/**
 * Tests that component fields written in different forms the registries allow compare equal, with the shared
 * registry data.
 */
class RegistryFieldTranslatorTest {

    private static final ASN1ObjectIdentifier STORAGE = TCGObjectIdentifier.tcgRegistryComponentClassDisk;

    private static final ASN1ObjectIdentifier SMBIOS = TCGObjectIdentifier.tcgRegistryComponentClassDmtf;

    @Test
    void nvmeVendorByNameMatchesVendorId() {
        TraitMap byName = component(STORAGE, "02010802", "Intel Corporation:8086:5cd2e4", "SSD", "0:SN1:nqn", "x:1");
        TraitMap byId = component(STORAGE, "02010802", "8086:8086:5CD2E4", "SSD", "0:SN1:nqn", "x:1");

        Assertions.assertTrue(ComponentMatcher.NORMALIZED.matchV3(List.of(byName), List.of(byId)));
        Assertions.assertFalse(ComponentMatcher.RAW.matchV3(List.of(byName), List.of(byId)));
    }

    @Test
    void ataFieldsAreNotReadAsNvme() {
        TraitMap first = component(STORAGE, "00000002", "Intel Corporation", "SSD", "S1:1", "1");
        TraitMap second = component(STORAGE, "00000002", "8086", "SSD", "S1:1", "1");

        Assertions.assertFalse(ComponentMatcher.NORMALIZED.matchV3(List.of(first), List.of(second)));
    }

    @Test
    void smbiosProcessorFamilyMatchesEitherWidth() {
        TraitMap oneByte = component(SMBIOS, "00040003", "Intel(R) Corporation", "C6", "", "");
        TraitMap twoBytes = component(SMBIOS, "00040003", "Intel(R) Corporation", "0x00c6", "", "");

        Assertions.assertTrue(ComponentMatcher.NORMALIZED.matchV3(List.of(oneByte), List.of(twoBytes)));
    }

    @Test
    void storageFieldOutsideComponentIsUnchanged() {
        RegistryFieldTranslator translator = new RegistryFieldTranslator();
        DERUTF8String value = new DERUTF8String("Intel Corporation:8086:5cd2e4");

        Assertions.assertSame(value, translator.translate(null, TCGObjectIdentifier.tcgTrCatComponentManufacturer,
                STORAGE, value));
    }

    private static TraitMap component(ASN1ObjectIdentifier registry, String classValue, String manufacturer,
                                      String model, String serial, String revision) {
        return TraitMap.builder()
                .trait(ComponentClassTrait.builder()
                        .traitRegistry(registry)
                        .traitValue(new DEROctetString(HexFormat.of().parseHex(classValue)))
                        .build())
                .trait(utf8(registry, TCGObjectIdentifier.tcgTrCatComponentManufacturer, manufacturer))
                .trait(utf8(registry, TCGObjectIdentifier.tcgTrCatComponentModel, model))
                .trait(utf8(registry, TCGObjectIdentifier.tcgTrCatComponentSerial, serial))
                .trait(utf8(registry, TCGObjectIdentifier.tcgTrCatComponentRevision, revision))
                .build();
    }

    private static UTF8StringTrait utf8(ASN1ObjectIdentifier registry, ASN1ObjectIdentifier category, String value) {
        return UTF8StringTrait.builder()
                .traitCategory(category)
                .traitRegistry(registry)
                .traitValue(new DERUTF8String(value))
                .build();
    }
}
