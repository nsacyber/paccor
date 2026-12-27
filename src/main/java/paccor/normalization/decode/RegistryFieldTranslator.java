package paccor.normalization.decode;

import java.util.Optional;
import java.util.Set;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.DERUTF8String;
import paccor.normalization.ComponentAwareTranslator;
import paccor.normalization.TraitValueTranslator;
import paccor.normalization.pci.PciIdsRegistry;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TraitMap;

/**
 * Translates component fields to the form their component class registry defines for comparison so that a field written
 * either way can be considered equal.
 */
public final class RegistryFieldTranslator implements ComponentAwareTranslator {

    private static final Set<ASN1ObjectIdentifier> REGISTRIES = Set.of(
            TCGObjectIdentifier.tcgRegistryComponentClassPcie,
            TCGObjectIdentifier.tcgRegistryComponentClassDisk,
            TCGObjectIdentifier.tcgRegistryComponentClassDmtf);

    private static final Set<ASN1ObjectIdentifier> CATEGORIES = Set.of(
            TCGObjectIdentifier.tcgTrCatComponentManufacturer,
            TCGObjectIdentifier.tcgTrCatComponentModel,
            TCGObjectIdentifier.tcgTrCatComponentSerial,
            TCGObjectIdentifier.tcgTrCatComponentRevision);

    private final PciIdsRegistry pci;

    private final ComponentFields component;

    /**
     * Creates a translator that uses the shared PCI ID registry.
     */
    public RegistryFieldTranslator() {
        this(null);
    }

    /**
     * Creates a translator that reads vendor names with the given PCI ID registry.
     * @param pci the PCI ID registry; the shared registry when null
     */
    public RegistryFieldTranslator(PciIdsRegistry pci) {
        this(pci, null);
    }

    private RegistryFieldTranslator(PciIdsRegistry pci, ComponentFields component) {
        this.pci = pci;
        this.component = component;
    }

    @Override
    public TraitValueTranslator forComponent(TraitMap component) {
        return new RegistryFieldTranslator(pci, ComponentFields.from(component));
    }

    @Override
    public boolean supports(ASN1ObjectIdentifier traitId, ASN1ObjectIdentifier traitCategory,
                            ASN1ObjectIdentifier traitRegistry) {
        return REGISTRIES.contains(traitRegistry) && CATEGORIES.contains(traitCategory);
    }

    @Override
    public ASN1Object translate(ASN1ObjectIdentifier traitId, ASN1ObjectIdentifier traitCategory,
                                ASN1ObjectIdentifier traitRegistry, ASN1Object rawValue) {
        if (!(rawValue instanceof ASN1UTF8String utf8) || utf8.getString().isEmpty()) {
            return rawValue;
        }
        String classValue = Optional.ofNullable(component)
                .filter(fields -> traitRegistry.equals(fields.registry()))
                .map(ComponentFields::classValue)
                .orElse(null);
        return ComponentDecoder.canonical(traitRegistry, classValue, traitCategory, utf8.getString(),
                        Optional.ofNullable(pci).orElseGet(PciIdsRegistry::get))
                .map(DecodedField::canonical)
                .filter(canonical -> !canonical.equals(utf8.getString()))
                .<ASN1Object>map(DERUTF8String::new)
                .orElse(rawValue);
    }
}
