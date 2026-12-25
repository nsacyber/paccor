package paccor.normalization.decode;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.normalization.HexNormalizer;
import paccor.normalization.registry.ComponentClassTables;
import paccor.tcg.credential.TCGObjectIdentifier;

/**
 * The Storage Component Class Registry. The first octet of a componentClassValue names the interface, and Tables 1 to
 * 3, Component Identity Information for ATA, SCSI and NVMe, define the fields:
 * <pre>
 *   ATA   componentClassValue    0x00 | 0x00 | 0x00 | ATA_FormFactor()
 *         componentManufacturer  ATA_AOI()
 *         componentSerial        ATA_String(SERIAL NUMBER) | ":" | ATA_UNIQUEID()
 *   SCSI  componentClassValue    0x01 | 0x00 | 0x00 | SPC_INQUIRY_Class()
 *         componentSerial        SPC_VPD_DI_UNIQUEID_String() | ":" | SPC_VPD_SN_String(PRODUCT SERIAL NUMBER)
 *   NVMe  componentClassValue    0x02 | PCIe_CC()
 *         componentManufacturer  NVMe_Val(VID) | ":" | NVMe_Val(SSVID) | ":" | NVMe_OUI(IEEE)
 *         componentSerial        NVMe_Val(FGUID) | ":" | NVMe_String(SN) | ":" | NVMe_String(SUBNQN)
 *         componentRevision      NVMe_Val(VER) | ":" | NVMe_String(FR)
 * </pre>
 * The ATA form factor names are those of the NOMINAL FORM FACTOR field of ATA/ATAPI Command Set - 4 (ACS-4), table
 * 241, and ACS-5, table 254. The SCSI peripheral device type names are those of SCSI Primary Commands - 5 (SPC-5),
 * table 150, and the INQUIRY data's first byte holds the PERIPHERAL QUALIFIER in bits 7:5 and the PERIPHERAL DEVICE
 * TYPE in bits 4:0.
 */
final class StorageFormat extends RegistryFormat {

    private static final int INTERFACE_SHIFT = 24;

    private static final int ATA = 0x00;

    private static final int SCSI = 0x01;

    private static final int NVME = 0x02;

    private static final int FORM_FACTOR_MASK = 0x0F;

    private static final int DEVICE_TYPE_MASK = 0x1F;

    private static final int QUALIFIER_SHIFT = 5;

    private static final int OCTET_MASK = 0xFF;

    private static final int CLASS_CODE_MASK = 0x00FFFFFF;

    private static final String CLASS_CODE_FORMAT = "%06X";

    private static final int COMPANY_ID_BYTES = 3;

    private static final int FRU_GUID_BYTES = 16;

    private static final int VERSION_BYTES = 4;

    private static final int THREE_PARTS = 3;

    private static final int TWO_PARTS = 2;

    private static final int MAJOR_SHIFT = 16;

    private static final int MINOR_SHIFT = 8;

    private static final int MAJOR_MASK = 0xFFFF;

    @Override
    List<String> classNames(int classValue, Names names) {
        List<String> classNames = new ArrayList<>();
        ComponentClassTables tables = names.tables();
        switch (classValue >>> INTERFACE_SHIFT) {
            case ATA -> {
                classNames.add("ATA");
                tables.typeName(ComponentClassTables.STORAGE, ATA, classValue & FORM_FACTOR_MASK)
                        .ifPresent(classNames::add);
            }
            case SCSI -> {
                classNames.add("SCSI");
                tables.typeName(ComponentClassTables.STORAGE, SCSI << INTERFACE_SHIFT, classValue & DEVICE_TYPE_MASK)
                        .ifPresent(classNames::add);
            }
            case NVME -> {
                classNames.add("NVMe");
                classNames.addAll(names.deviceClass(String.format(CLASS_CODE_FORMAT, classValue & CLASS_CODE_MASK)));
            }
            default -> {
            }
        }
        return classNames;
    }

    @Override
    List<FieldPart> classParts(int classValue, Names names) {
        int qualifier = (classValue & OCTET_MASK) >>> QUALIFIER_SHIFT;
        return classValue >>> INTERFACE_SHIFT == SCSI && qualifier != 0
                ? List.of(FieldPart.of("Peripheral qualifier", Integer.toBinaryString(qualifier) + "b"))
                : List.of();
    }

    @Override
    Optional<DecodedField> field(ASN1ObjectIdentifier category, String label, String value,
                                 ComponentFields component, Names names) {
        return classValue(component).flatMap(classValue -> switch (classValue >>> INTERFACE_SHIFT) {
            case ATA -> ata(category, label, value, names);
            case SCSI -> scsi(category, label, value);
            case NVME -> nvme(category, label, value, names);
            default -> Optional.empty();
        });
    }

    private static Optional<DecodedField> ata(ASN1ObjectIdentifier category, String label, String value,
                                              Names names) {
        if (TCGObjectIdentifier.tcgTrCatComponentManufacturer.equals(category)) {
            return Optional.of(DecodedField.single(category, label,
                    hex("IEEE company ID", value, COMPANY_ID_BYTES, names.company(value.trim()))));
        }
        if (TCGObjectIdentifier.tcgTrCatComponentSerial.equals(category)) {
            return splitLast(value).map(parts -> DecodedField.of(category, label, value, List.of(
                    FieldPart.of("Serial number", parts.get(0)),
                    hex("Unique ID", parts.get(1))), 0, 1));
        }
        return Optional.empty();
    }

    private static Optional<DecodedField> scsi(ASN1ObjectIdentifier category, String label, String value) {
        if (TCGObjectIdentifier.tcgTrCatComponentSerial.equals(category)) {
            return split(value, TWO_PARTS).map(parts -> DecodedField.of(category, label, value, List.of(
                    hex("Device identifier", parts.get(0)),
                    FieldPart.of("Product serial number", parts.get(1))), 1, 0));
        }
        return Optional.empty();
    }

    private static Optional<DecodedField> nvme(ASN1ObjectIdentifier category, String label, String value,
                                               Names names) {
        if (TCGObjectIdentifier.tcgTrCatComponentManufacturer.equals(category)) {
            return split(value, THREE_PARTS).map(parts -> DecodedField.of(category, label, value, List.of(
                    pciVendor("Vendor", parts.get(0), names),
                    pciVendor("Subsystem vendor", parts.get(1), names),
                    hex("IEEE OUI", parts.get(2), COMPANY_ID_BYTES, names.company(parts.get(2).trim()))), 0));
        }
        if (TCGObjectIdentifier.tcgTrCatComponentSerial.equals(category)) {
            return split(value, THREE_PARTS).map(parts -> {
                FieldPart fruGuid = hex("FRU GUID", parts.get(0), FRU_GUID_BYTES, Optional.empty());
                List<FieldPart> fields = List.of(fruGuid, FieldPart.of("Serial number", parts.get(1)),
                        FieldPart.of("NQN", parts.get(2)));
                return HexNormalizer.isZero(parts.get(0))
                        ? DecodedField.of(category, label, value, fields, 1, 2)
                        : DecodedField.of(category, label, value, fields, 1, 2, 0);
            });
        }
        if (TCGObjectIdentifier.tcgTrCatComponentRevision.equals(category)) {
            return split(value, TWO_PARTS).map(parts -> DecodedField.of(category, label, value, List.of(
                    hex("Version", parts.get(0), VERSION_BYTES, version(parts.get(0).trim())),
                    FieldPart.of("Firmware revision", parts.get(1))), 1, 0));
        }
        return Optional.empty();
    }

    /**
     * The NVMe version, from the Version register: "Major Version Number (MJR)" in bits 31:16, "Minor Version Number
     * (MNR)" in bits 15:08 and "Tertiary Version Number (TER)" in bits 07:00.
     */
    private static Optional<String> version(String register) {
        return HexNormalizer.parseHexDigits(register, CLASS_DIGITS).map(value -> {
            int tertiary = value & OCTET_MASK;
            return "NVMe " + (value >>> MAJOR_SHIFT & MAJOR_MASK) + "." + (value >>> MINOR_SHIFT & OCTET_MASK)
                    + (tertiary == 0 ? "" : "." + tertiary);
        });
    }
}
