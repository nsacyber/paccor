package paccor.tcg.credential;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

class TraitIdTest {
    @Test
    void everyRegisteredTraitClassHasAFactory() {
        TraitId.getRegisteredIds().forEach(id -> Assertions.assertTrue(
                TraitId.factoryFor(TraitId.getTraitClassForId(id)).isPresent(), id.getId()));
        TraitId.getRegisteredAliases().forEach(alias -> Assertions.assertTrue(
                TraitId.factoryFor(TraitId.getTraitClassByAlias(alias)).isPresent(), alias));
        Assertions.assertTrue(TraitId.factoryFor(ASN1ObjectTrait.class).isPresent());
    }

    @Test
    void traitsAreCreatedByClassWithoutReflection() {
        BooleanTrait trait = BooleanTrait.builder()
                .traitCategory(TCGObjectIdentifier.tcgTrCatComponentFieldReplaceable)
                .traitValue(ASN1Boolean.TRUE)
                .build();

        Assertions.assertEquals(trait, Trait.getInstance(trait.toASN1Primitive(), BooleanTrait.class));
        Assertions.assertEquals(trait, Trait.getInstance(trait, BooleanTrait.class));
        Assertions.assertNull(Trait.getInstance(null, BooleanTrait.class));
    }

    @Test
    void unknownIdsFallBackAndUnregisteredClassesAreRejected() {
        Assertions.assertEquals(ASN1ObjectTrait.class, TraitId.getTraitClassForId(new ASN1ObjectIdentifier("1.2.3.4")));
        Assertions.assertEquals(ASN1ObjectTrait.class, TraitId.getTraitClassForCategory(new ASN1ObjectIdentifier("1.2.3.4")));
        Assertions.assertNull(TraitId.getTraitClassByAlias("noSuchAlias"));
        Assertions.assertNull(TraitId.getTraitClassByAlias(null));
        Assertions.assertThrows(IllegalArgumentException.class, () -> Trait.getInstance(null, Trait.class));
    }
}
