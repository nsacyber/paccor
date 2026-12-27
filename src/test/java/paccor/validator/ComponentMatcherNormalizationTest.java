package paccor.validator;

import java.util.List;
import org.bouncycastle.asn1.DERUTF8String;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TraitMap;
import paccor.tcg.credential.UTF8StringTrait;

public class ComponentMatcherNormalizationTest {

    @Test
    public void manufacturerSynonymsAreEqualAfterNormalization() {
        ComponentMatcher matcher = ComponentMatcher.NORMALIZED;

        // expected vendor uses "Unknown"; actual uses "n/A" with spaces and sample_testgen1 case
        TraitMap expected = TraitMap.builder()
                .trait(UTF8StringTrait.builder()
                        .traitCategory(TCGObjectIdentifier.tcgTrCatPlatformManufacturer)
                        .traitRegistry(TCGObjectIdentifier.tcgRegistry)
                        .traitValue(new DERUTF8String("Unknown"))
                        .build())
                .build();
        TraitMap actual = TraitMap.builder()
                .trait(UTF8StringTrait.builder()
                        .traitCategory(TCGObjectIdentifier.tcgTrCatPlatformManufacturer)
                        .traitRegistry(TCGObjectIdentifier.tcgRegistry)
                        .traitValue(new DERUTF8String("  n/A  "))
                        .build())
                .build();

        Assertions.assertTrue(matcher.matchV3(List.of(expected), List.of(actual)), "Manufacturer synonyms should normalize to match");
    }

    @Test
    public void pciVendorMatchUsingPciIds() {
        ComponentMatcher matcher = ComponentMatcher.NORMALIZED;

        // expected has vendor name (from pci.ids) with PCI registry OID; actual has hex id
        // Use COMPONENT manufacturer since PciFieldTranslator only works on component fields
        TraitMap expected = TraitMap.builder()
                .trait(UTF8StringTrait.builder()
                        .traitCategory(TCGObjectIdentifier.tcgTrCatComponentManufacturer)
                        .traitRegistry(ComponentMatcher.PCI_REGISTRY_OID)
                        .traitValue(new DERUTF8String("Intel Corporation::"))
                        .build())
                .build();
        TraitMap actual = TraitMap.builder()
                .trait(UTF8StringTrait.builder()
                        .traitCategory(TCGObjectIdentifier.tcgTrCatComponentManufacturer)
                        .traitRegistry(ComponentMatcher.PCI_REGISTRY_OID)
                        .traitValue(new DERUTF8String("8086::"))
                        .build())
                .build();

        Assertions.assertTrue(matcher.matchV3(List.of(expected), List.of(actual)), "PCI vendor name should canonicalize to vendor ID and match");
        // reversed order should also pass
        Assertions.assertTrue(matcher.matchV3(List.of(actual), List.of(expected)));
    }

    @Test
    public void actualWithExtraHardwareTraitDoesNotMatch() {
        ComponentMatcher matcher = new ComponentMatcher(List.of());

        TraitMap expected = TraitMap.builder()
                .trait(UTF8StringTrait.builder()
                        .traitCategory(TCGObjectIdentifier.tcgTrCatComponentManufacturer)
                        .traitRegistry(TCGObjectIdentifier.tcgRegistry)
                        .traitValue(new DERUTF8String("SomeVendor"))
                        .build())
                .build();
        TraitMap actual = TraitMap.builder()
                .trait(UTF8StringTrait.builder()
                        .traitCategory(TCGObjectIdentifier.tcgTrCatComponentManufacturer)
                        .traitRegistry(TCGObjectIdentifier.tcgRegistry)
                        .traitValue(new DERUTF8String("SomeVendor"))
                        .build())
                .trait(UTF8StringTrait.builder()
                        .traitCategory(TCGObjectIdentifier.tcgTrCatComponentModel)
                        .traitRegistry(TCGObjectIdentifier.tcgRegistry)
                        .traitValue(new DERUTF8String("Extra"))
                        .build())
                .build();

        Assertions.assertFalse(matcher.matchV3(List.of(expected), List.of(actual)));
    }
}
