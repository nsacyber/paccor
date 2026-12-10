package paccor.normalization;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERUTF8String;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.tcg.credential.CertificateIdentifierTrait;
import paccor.tcg.credential.CertificateIdentifierTraitTest;
import paccor.tcg.credential.ComponentIdentifierV11TraitTest;
import paccor.tcg.credential.ComponentIdentifierV2;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.Trait;
import paccor.tcg.credential.TraitCollection;
import paccor.tcg.credential.TraitMap;
import paccor.tcg.credential.UTF8StringTrait;

public class ComponentIdentifierV2ConverterTest {
    private static final ComponentIdentifierV2 V2 = ComponentIdentifierV11TraitTest.CI_1;
    private static final ASN1ObjectIdentifier REGISTRY = V2.getComponentClass().getComponentClassRegistry();

    private static TraitMap withExtra(Trait<?, ?> extra) {
        TraitMap.TraitMapBuilder builder = TraitMap.builder();
        TraitCollection.from(ComponentIdentifierV2Converter.toTraitMap(V2)).forEach(builder::trait);
        builder.trait(extra);
        return builder.build();
    }

    @Test
    public void roundTripKeepsPlatformCertificateFields() {
        Assertions.assertEquals(V2, ComponentIdentifierV2Converter.fromTraitMap(ComponentIdentifierV2Converter.toTraitMap(V2)));
    }

    @Test
    public void certificateTraitOutsidePlatformCategoriesIsNotCompacted() {
        TraitMap traits = withExtra(CertificateIdentifierTrait.builder()
                .traitCategory(TCGObjectIdentifier.tcgTrCatEkCertificate)
                .traitRegistry(REGISTRY)
                .traitValue(CertificateIdentifierTraitTest.CI_1)
                .build());

        Assertions.assertNull(ComponentIdentifierV2Converter.fromTraitMap(traits));
        Assertions.assertSame(traits, ComponentIdentifierV2Converter.toCertificateTraitMap(traits));
    }

    @Test
    public void secondValueForASingleValuedFieldIsNotCompacted() {
        TraitMap traits = withExtra(UTF8StringTrait.builder()
                .traitCategory(TCGObjectIdentifier.tcgTrCatComponentManufacturer)
                .traitRegistry(REGISTRY)
                .traitValue(new DERUTF8String("Another manufacturer"))
                .build());

        Assertions.assertNull(ComponentIdentifierV2Converter.fromTraitMap(traits));
    }

    @Test
    public void categoryWithoutAV2FieldIsNotCompacted() {
        TraitMap traits = withExtra(UTF8StringTrait.builder()
                .traitCategory(TCGObjectIdentifier.tcgTrCatPlatformModel)
                .traitRegistry(REGISTRY)
                .traitValue(new DERUTF8String("not a component field"))
                .build());

        Assertions.assertNull(ComponentIdentifierV2Converter.fromTraitMap(traits));
    }
}
