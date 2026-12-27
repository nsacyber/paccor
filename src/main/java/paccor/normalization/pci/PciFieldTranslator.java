package paccor.normalization.pci;

import java.util.Set;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.DERUTF8String;
import paccor.normalization.TraitValueTranslator;
import paccor.normalization.decode.ComponentDecoder;
import paccor.normalization.decode.DecodedField;
import paccor.normalization.decode.RegistryFieldTranslator;
import paccor.tcg.credential.TCGObjectIdentifier;

/**
 * Translator for PCIe component fields with compound colon-delimited format.
 * Activates when traitRegistry == tcgRegistryComponentClassPcie.
 * Field formats per TCG PCIe Component Class Registry v1 r18:
 * - Manufacturer: VendorID:SubsysVendorID:VPD_MN
 * - Model: DeviceID:SubsysID:VPD_PN
 * - Serial: SerialNumber:VPD_SN
 * - Revision: RevisionID
 * Hex IDs are normalized (lowercase, zero-padded) and translated via pci.ids.
 * VPD strings are preserved as-is (case-sensitive, no synonym normalization).
 * {@link RegistryFieldTranslator} translates the fields of the PCIe, Storage and SMBIOS registries.
 * It leaves a field without the registry's form unchanged.
 */
public final class PciFieldTranslator implements TraitValueTranslator {

    private static final Set<ASN1ObjectIdentifier> CATEGORIES = Set.of(
            TCGObjectIdentifier.tcgTrCatComponentManufacturer,
            TCGObjectIdentifier.tcgTrCatComponentModel,
            TCGObjectIdentifier.tcgTrCatComponentSerial,
            TCGObjectIdentifier.tcgTrCatComponentRevision);

    private final PciIdsRegistry registry;

    /**
     * Creates a translator that uses the shared PCI ID registry.
     */
    public PciFieldTranslator() {
        this.registry = PciIdsRegistry.get();
    }

    /**
     * Constructor for testing with a custom registry.
     * @param registry the registry to look names up in; the shared registry when null
     */
    public PciFieldTranslator(PciIdsRegistry registry) {
        this.registry = registry != null ? registry : PciIdsRegistry.get();
    }

    @Override
    public boolean supports(ASN1ObjectIdentifier traitId,
                           ASN1ObjectIdentifier traitCategory,
                           ASN1ObjectIdentifier traitRegistry) {
        // Activate only for PCIe component class registry
        return TCGObjectIdentifier.tcgRegistryComponentClassPcie.equals(traitRegistry);
    }

    @Override
    public ASN1Object translate(ASN1ObjectIdentifier traitId,
                               ASN1ObjectIdentifier traitCategory,
                               ASN1ObjectIdentifier traitRegistry,
                               ASN1Object rawValue) {
        if (!(rawValue instanceof ASN1UTF8String utf8)) {
            return rawValue;
        }

        String input = utf8.getString();
        if (input.isEmpty() || !CATEGORIES.contains(traitCategory)) {
            return rawValue;
        }

        return ComponentDecoder.canonical(TCGObjectIdentifier.tcgRegistryComponentClassPcie, null, traitCategory,
                        input, registry)
                .map(DecodedField::canonical)
                .<ASN1Object>map(DERUTF8String::new)
                .orElseThrow(() -> new IllegalArgumentException(
                        "PCI field does not have the registry's colon-delimited fields: " + input));
    }
}
