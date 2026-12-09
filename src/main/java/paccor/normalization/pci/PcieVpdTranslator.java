package paccor.normalization.pci;

import java.util.Optional;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.DERUTF8String;
import paccor.normalization.TraitValueTranslator;
import paccor.tcg.credential.TCGObjectIdentifier;

/**
 * Drops the Vital Product Data (VPD) segment from PCIe component fields so that components compare equal
 * regardless of whether a collector could read VPD.
 * Field formats per TCG PCIe Component Class Registry:
 * <ul>
 *     <li>Manufacturer: {@code VendorID:SubsysVendorID:VPD_MN} becomes {@code VendorID:SubsysVendorID:}</li>
 *     <li>Model: {@code DeviceID:SubsysID:VPD_PN} becomes {@code DeviceID:SubsysID:}</li>
 *     <li>Serial: {@code SerialNumber:VPD_SN} becomes {@code SerialNumber:}</li>
 * </ul>
 * Values that do not have the expected number of fields are left unchanged. Combine with
 * {@link PciFieldTranslator} to also normalize the hex identifiers.
 */
public final class PcieVpdTranslator implements TraitValueTranslator {

    /**
     * Creates the translator.
     */
    public PcieVpdTranslator() {
    }

    @Override
    public boolean supports(ASN1ObjectIdentifier traitId,
                            ASN1ObjectIdentifier traitCategory,
                            ASN1ObjectIdentifier traitRegistry) {
        return TCGObjectIdentifier.tcgRegistryComponentClassPcie.equals(traitRegistry)
                && fieldCount(traitCategory).isPresent();
    }

    @Override
    public ASN1Object translate(ASN1ObjectIdentifier traitId,
                                ASN1ObjectIdentifier traitCategory,
                                ASN1ObjectIdentifier traitRegistry,
                                ASN1Object rawValue) {
        return Optional.ofNullable(rawValue)
                .filter(ASN1UTF8String.class::isInstance)
                .map(ASN1UTF8String.class::cast)
                .flatMap(value -> fieldCount(traitCategory).flatMap(count -> withoutVpd(value.getString(), count)))
                .<ASN1Object>map(DERUTF8String::new)
                .orElse(rawValue);
    }

    private static Optional<Integer> fieldCount(ASN1ObjectIdentifier traitCategory) {
        if (TCGObjectIdentifier.tcgTrCatComponentManufacturer.equals(traitCategory)
                || TCGObjectIdentifier.tcgTrCatComponentModel.equals(traitCategory)) {
            return Optional.of(3);
        }
        if (TCGObjectIdentifier.tcgTrCatComponentSerial.equals(traitCategory)) {
            return Optional.of(2);
        }
        return Optional.empty();
    }

    private static Optional<String> withoutVpd(String value, int fieldCount) {
        int vpdStart = value.lastIndexOf(':') + 1;
        return Optional.of(value)
                .filter(text -> text.split(":", -1).length == fieldCount)
                .map(text -> text.substring(0, vpdStart));
    }
}
