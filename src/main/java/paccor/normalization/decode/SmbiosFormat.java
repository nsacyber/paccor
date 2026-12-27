package paccor.normalization.decode;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.normalization.HexNormalizer;
import paccor.normalization.registry.ComponentClassTables;
import paccor.tcg.credential.TCGObjectIdentifier;

/**
 * The SMBIOS Component Class Registry.
 * <pre>
 *   BIOS       componentRevision      Value @ 0x14 | 0x15        (System BIOS Major and Minor Release)
 *   Chassis    componentModel         Value @ 0x05               (chassis type)
 *   Processor  componentModel         Value @ 0x06               (Processor Family)
 *   TPM        componentManufacturer  Value @ 0x04 - 0x07        (Vendor ID)
 *              componentModel         Value @ 0x08 | 0x09        (Major and Minor Spec Version)
 * </pre>
 */
final class SmbiosFormat extends RegistryFormat {

    private static final String PROCESSOR_FAMILY = "Processor Family";

    private static final String EXTENSION_BYTE_1 = "Firmware Characteristics Extension Byte 1";

    private static final String EXTENSION_BYTE_2 = "Firmware Characteristics Extension Byte 2";

    private static final int CATEGORY_MASK = 0xFFFF0000;

    private static final int TYPE_SHIFT = 16;

    private static final int OCTET_SHIFT = 8;

    private static final int OCTET_MASK = 0xFF;

    private static final int WORD_MASK = 0xFFFF;

    private static final int CHASSIS_TYPE_MASK = 0x7F;

    private static final int BIOS = 0x00;

    private static final int CHASSIS = 0x03;

    private static final int PROCESSOR = 0x04;

    private static final int TPM = 0x2B;

    private static final int OCTET_DIGITS = 2;

    private static final int WORD_DIGITS = 4;

    private static final int DWORD_DIGITS = 8;

    private static final int WORD_BYTES = 2;

    private static final int DWORD_BYTES = 4;

    private static final int PRINTABLE_START = 0x20;

    private static final int PRINTABLE_END = 0x7E;

    @Override
    List<String> classNames(int classValue, Names names) {
        ComponentClassTables tables = names.tables();
        int type = classValue >>> TYPE_SHIFT & OCTET_MASK;
        int category = classValue & CATEGORY_MASK;
        List<String> classNames = new ArrayList<>();
        tables.categoryName(ComponentClassTables.SMBIOS, category).ifPresentOrElse(classNames::add,
                () -> classNames.add("SMBIOS type " + type));
        if (type != BIOS) {
            int typeValue = type == CHASSIS ? classValue & CHASSIS_TYPE_MASK : classValue & OCTET_MASK;
            tables.typeName(ComponentClassTables.SMBIOS, category, typeValue).ifPresent(classNames::add);
        }
        return classNames;
    }

    @Override
    List<FieldPart> classParts(int classValue, Names names) {
        if ((classValue >>> TYPE_SHIFT & OCTET_MASK) != BIOS) {
            return List.of();
        }
        ComponentClassTables tables = names.tables();
        List<String> flags = new ArrayList<>(tables.setBits(EXTENSION_BYTE_1, classValue >>> OCTET_SHIFT & OCTET_MASK));
        flags.addAll(tables.setBits(EXTENSION_BYTE_2, classValue & OCTET_MASK));
        return List.of(new FieldPart("Firmware Characteristics Extension Bytes",
                String.format("%04X", classValue & WORD_MASK), null,
                flags.isEmpty() ? Optional.empty() : Optional.of(String.join(", ", flags))));
    }

    @Override
    Optional<DecodedField> field(ASN1ObjectIdentifier category, String label, String value,
                                 ComponentFields component, Names names) {
        String trimmed = value.trim();
        return classValue(component).flatMap(classValue -> switch (classValue >>> TYPE_SHIFT & OCTET_MASK) {
            case BIOS -> TCGObjectIdentifier.tcgTrCatComponentRevision.equals(category)
                    ? hexValue(trimmed, WORD_DIGITS)
                            .map(release -> part(category, label, "System BIOS release", value, WORD_BYTES,
                                    Optional.of((release >>> OCTET_SHIFT) + "." + (release & OCTET_MASK))))
                    : Optional.empty();
            case CHASSIS -> TCGObjectIdentifier.tcgTrCatComponentModel.equals(category)
                    ? hexValue(trimmed, OCTET_DIGITS)
                            .map(chassis -> part(category, label, "Chassis type", value, 1,
                                    names.tables().typeName(ComponentClassTables.SMBIOS, classValue & CATEGORY_MASK,
                                            chassis & CHASSIS_TYPE_MASK)))
                    : Optional.empty();
            case PROCESSOR -> TCGObjectIdentifier.tcgTrCatComponentModel.equals(category)
                    ? hexValue(trimmed, OCTET_DIGITS)
                            .or(() -> hexValue(trimmed, WORD_DIGITS))
                            .map(family -> part(category, label, "Processor family", value, WORD_BYTES,
                                    names.tables().fieldValue(PROCESSOR_FAMILY, family)))
                    : Optional.empty();
            case TPM -> tpm(category, label, value, trimmed);
            default -> Optional.empty();
        });
    }

    private static Optional<DecodedField> tpm(ASN1ObjectIdentifier category, String label, String value,
                                              String trimmed) {
        if (TCGObjectIdentifier.tcgTrCatComponentManufacturer.equals(category)
                && hexValue(trimmed, DWORD_DIGITS).isPresent()) {
            return Optional.of(part(category, label, "TPM vendor ID", value, DWORD_BYTES, vendor(HexNormalizer.normalize(trimmed))));
        }
        if (TCGObjectIdentifier.tcgTrCatComponentModel.equals(category)) {
            return hexValue(trimmed, WORD_DIGITS)
                    .map(version -> part(category, label, "TPM specification version", value, WORD_BYTES,
                            Optional.of("TPM " + (version >>> OCTET_SHIFT) + "." + (version & OCTET_MASK))));
        }
        return Optional.empty();
    }

    /**
     * A structure value written as hex digits, with or without a prefix such as {@code 0x}.
     */
    private static Optional<Integer> hexValue(String text, int digits) {
        return HexNormalizer.parseHexDigits(HexNormalizer.normalize(text), digits);
    }

    private static DecodedField part(ASN1ObjectIdentifier category, String label, String partLabel, String value,
                                     int bytes, Optional<String> name) {
        return DecodedField.single(category, label, hex(partLabel, value, bytes, name));
    }

    /**
     * The TPM vendor ID as text: four ASCII characters, such as {@code IFX} and a NUL.
     */
    private static Optional<String> vendor(String hex) {
        StringBuilder vendor = new StringBuilder();
        for (byte b : HexFormat.of().parseHex(hex)) {
            if (b == 0) {
                continue;
            }
            if (b < PRINTABLE_START || b > PRINTABLE_END) {
                return Optional.empty();
            }
            vendor.append(new String(new byte[] {b}, StandardCharsets.US_ASCII));
        }
        return Optional.of(vendor.toString().trim()).filter(text -> !text.isEmpty());
    }
}
