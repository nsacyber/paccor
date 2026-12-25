package paccor.normalization.decode;

import java.util.List;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.normalization.HexNormalizer;
import paccor.tcg.credential.TCGObjectIdentifier;

/**
 * The PCIe-based Component Class Registry. Its Table 1, Component Identity Information:
 * <pre>
 *   componentClassValue    0x00 | Val(Class Code Register)
 *   componentManufacturer  Val(Vendor ID Register) | ":" | Val(Subsystem Vendor ID Register) | ":" | VPD_str(MN)
 *   componentModel         Val(Device ID Register) | ":" | Val(Subsystem ID Register) | ":" | VPD_str(PN)
 *   componentSerial        EUI_64(Serial Number Register) | ":" | VPD_str(SN)
 *   componentRevision      Val(Revision ID Register)
 * </pre>
 * IDs are compared as lowercase hex with leading zeros, a vendor given by name as its ID, and Vital Product Data as it
 * is.
 */
final class PcieFormat extends RegistryFormat {

    private static final int ID_PARTS = 3;

    private static final int SERIAL_PARTS = 2;

    private static final int ID_BYTES = 2;

    private static final int EUI_64_BYTES = 8;

    private static final int REVISION_BYTES = 1;

    private static final int CLASS_CODE_MASK = 0x00FFFFFF;

    private static final String CLASS_CODE_FORMAT = "%06X";

    @Override
    List<String> classNames(int classValue, Names names) {
        return names.deviceClass(String.format(CLASS_CODE_FORMAT, classValue & CLASS_CODE_MASK));
    }

    @Override
    Optional<DecodedField> field(ASN1ObjectIdentifier category, String label, String value,
                                 ComponentFields component, Names names) {
        if (TCGObjectIdentifier.tcgTrCatComponentManufacturer.equals(category)) {
            return manufacturer(category, label, value, names);
        }
        if (TCGObjectIdentifier.tcgTrCatComponentModel.equals(category)) {
            return model(category, label, value, component, names);
        }
        if (TCGObjectIdentifier.tcgTrCatComponentSerial.equals(category)) {
            return serial(category, label, value);
        }
        if (TCGObjectIdentifier.tcgTrCatComponentRevision.equals(category)) {
            return Optional.of(DecodedField.single(category, label, new FieldPart("Revision ID", value,
                    HexNormalizer.normalize(value.trim(), REVISION_BYTES), Optional.empty())));
        }
        return Optional.empty();
    }

    private static Optional<DecodedField> manufacturer(ASN1ObjectIdentifier category, String label, String value,
                                                       Names names) {
        return split(value, ID_PARTS).map(parts -> DecodedField.of(category, label, value, List.of(
                pciVendor("Vendor", parts.get(0), names),
                pciVendor("Subsystem vendor", parts.get(1), names),
                FieldPart.of("VPD manufacturer", parts.get(2))), 0));
    }

    private static Optional<DecodedField> model(ASN1ObjectIdentifier category, String label, String value,
                                                ComponentFields component, Names names) {
        Optional<List<String>> vendors = Optional.ofNullable(component.manufacturer())
                .flatMap(manufacturer -> split(manufacturer, ID_PARTS))
                .map(parts -> parts.stream()
                        .limit(2)
                        .map(part -> names.pci().canonicalVendorId(part.trim()).orElse(part.trim()))
                        .toList());
        String vendorId = vendors.map(ids -> ids.get(0)).orElse(null);
        String subsystemVendorId = vendors.map(ids -> ids.get(1)).orElse(null);
        return split(value, ID_PARTS).map(parts -> {
            String deviceId = HexNormalizer.normalize(parts.get(0).trim(), ID_BYTES);
            String subsystemId = HexNormalizer.normalize(parts.get(1).trim(), ID_BYTES);
            return DecodedField.of(category, label, value, List.of(
                    new FieldPart("Device", parts.get(0), deviceId, names.device(vendorId, deviceId)),
                    new FieldPart("Subsystem", parts.get(1), subsystemId,
                            names.subsystem(vendorId, deviceId, subsystemVendorId, subsystemId)),
                    FieldPart.of("VPD part number", parts.get(2))), 0);
        });
    }

    private static Optional<DecodedField> serial(ASN1ObjectIdentifier category, String label, String value) {
        return split(value, SERIAL_PARTS).map(parts -> {
            String eui64 = parts.get(0);
            FieldPart serialNumber = new FieldPart("Device serial number (EUI-64)", eui64,
                    HexNormalizer.normalize(eui64.trim(), EUI_64_BYTES),
                    HexNormalizer.isZero(eui64) ? Optional.empty() : HexNormalizer.formatOctets(eui64.trim(), "-"));
            FieldPart vpdSerial = FieldPart.of("VPD serial number", parts.get(1));
            int primary = !vpdSerial.isEmpty() ? 1 : !serialNumber.isEmpty() && !HexNormalizer.isZero(eui64) ? 0 : -1;
            return new DecodedField(category, label, value, List.of(serialNumber, vpdSerial), primary);
        });
    }
}
