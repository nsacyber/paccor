package paccor.normalization.decode;

import java.util.List;
import java.util.Locale;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.normalization.ComponentIdentifierV2Converter;
import paccor.normalization.HexNormalizer;
import paccor.tcg.credential.ComponentAddress;
import paccor.tcg.credential.ComponentClassTrait;
import paccor.tcg.credential.NetworkMACTrait;
import paccor.tcg.credential.PENTrait;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TraitCollection;
import paccor.tcg.credential.TraitMap;

/**
 * The identifying fields of a component.
 * @param registry the componentClassRegistry; null for a component without a class
 * @param classValue the componentClassValue as hex digits; null for a component without a class
 * @param manufacturer the componentManufacturer; null if absent
 * @param model the componentModel; null if absent
 * @param serial the componentSerial; null if absent
 * @param revision the componentRevision; null if absent
 * @param manufacturerId the componentManufacturerId, a private enterprise number OID; null if absent
 * @param addresses the componentAddresses
 */
public record ComponentFields(ASN1ObjectIdentifier registry, String classValue, String manufacturer, String model,
                              String serial, String revision, ASN1ObjectIdentifier manufacturerId,
                              List<ComponentAddress> addresses) {

    /**
     * Copies the addresses, and writes the class value in uppercase.
     */
    public ComponentFields {
        classValue = classValue == null ? null : classValue.trim().toUpperCase(Locale.ROOT);
        addresses = addresses == null ? List.of() : List.copyOf(addresses);
    }

    /**
     * A component's fields from its traits. The class is that of its componentClass trait, whose traitRegistry is
     * the componentClassRegistry; the other fields are the first trait of each category.
     * @param component the component's traits; a ComponentIdentifierV11 trait is read as the traits it holds
     * @return the fields
     */
    public static ComponentFields from(TraitMap component) {
        TraitCollection traits = TraitCollection.from(ComponentIdentifierV2Converter.normalizeTraitMap(component));
        Optional<ComponentClassTrait> componentClass = traits.firstTrait(ComponentClassTrait.class);
        return new ComponentFields(
                componentClass.map(ComponentClassTrait::getTraitRegistry).orElse(null),
                componentClass.map(trait -> HexNormalizer.toHexString(trait.getTraitValue().getOctets())).orElse(null),
                traits.firstStringWithCategory(TCGObjectIdentifier.tcgTrCatComponentManufacturer).orElse(null),
                traits.firstStringWithCategory(TCGObjectIdentifier.tcgTrCatComponentModel).orElse(null),
                traits.firstStringWithCategory(TCGObjectIdentifier.tcgTrCatComponentSerial).orElse(null),
                traits.firstStringWithCategory(TCGObjectIdentifier.tcgTrCatComponentRevision).orElse(null),
                traits.firstTrait(PENTrait.class).map(PENTrait::getTraitValue).orElse(null),
                traits.traits(NetworkMACTrait.class).stream().map(NetworkMACTrait::getTraitValue).toList());
    }

    /**
     * A field by its trait category.
     * @param category one of the component's string field categories, such as {@code tcgTrCatComponentModel}
     * @return the field; null if absent or not one of the string fields
     */
    public String field(ASN1ObjectIdentifier category) {
        if (TCGObjectIdentifier.tcgTrCatComponentManufacturer.equals(category)) {
            return manufacturer;
        }
        if (TCGObjectIdentifier.tcgTrCatComponentModel.equals(category)) {
            return model;
        }
        if (TCGObjectIdentifier.tcgTrCatComponentSerial.equals(category)) {
            return serial;
        }
        if (TCGObjectIdentifier.tcgTrCatComponentRevision.equals(category)) {
            return revision;
        }
        return null;
    }
}
