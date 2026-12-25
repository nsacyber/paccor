package paccor.normalization.decode;

import java.util.List;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.normalization.HexNormalizer;

/**
 * How a component class registry defines a component's class value and fields.
 */
abstract class RegistryFormat {

    /**
     * The digits of a componentClassValue, an OCTET STRING SIZE(4).
     */
    static final int CLASS_DIGITS = 8;

    private static final String DELIMITER = ":";

    /**
     * The names of a class value.
     * @param classValue the class value as eight hex digits
     * @param names the lookups
     * @return the names, most general first; empty if unknown
     */
    abstract List<String> classNames(int classValue, Names names);

    /**
     * The values a class holds besides its kind.
     * @param classValue the class value as eight hex digits
     * @param names the lookups
     * @return the values; none by default
     */
    List<FieldPart> classParts(int classValue, Names names) {
        return List.of();
    }

    /**
     * A field as the registry defines it.
     * @param category the field's trait category
     * @param label what the field is
     * @param value the field
     * @param component the component, for fields whose form depends on its class or whose names depend on another
     *                  field
     * @param names the lookups
     * @return the field; empty if the registry does not define it, or the value does not have the registry's form
     */
    abstract Optional<DecodedField> field(ASN1ObjectIdentifier category, String label, String value,
                                          ComponentFields component, Names names);

    /**
     * The class value of a component.
     * @param component the component
     * @return the class value; empty if it is not eight hex digits
     */
    static Optional<Integer> classValue(ComponentFields component) {
        return HexNormalizer.parseHexDigits(component.classValue(), CLASS_DIGITS);
    }

    /**
     * Splits a field the registry joins with colons, the last part keeping any further colons.
     * @param value the field
     * @param count the number of parts
     * @return the parts; empty if the field has fewer
     */
    static Optional<List<String>> split(String value, int count) {
        String[] parts = value.split(DELIMITER, count);
        return parts.length == count ? Optional.of(List.of(parts)) : Optional.empty();
    }

    /**
     * Splits a field at its last colon, for a first part that may hold colons.
     * @param value the field
     * @return the two parts; empty if the field has no colon
     */
    static Optional<List<String>> splitLast(String value) {
        int index = value.lastIndexOf(DELIMITER);
        return index < 0 ? Optional.empty() : Optional.of(List.of(value.substring(0, index), value.substring(index + 1)));
    }

    /**
     * A part holding a hex value, compared as lowercase hex with leading zeros.
     * @param label what the part is
     * @param value the part
     * @param bytes the bytes the value holds
     * @param name what the value names; empty if unknown
     * @return the part; compared as it is if it is not hex
     */
    static FieldPart hex(String label, String value, int bytes, Optional<String> name) {
        String trimmed = value.trim();
        String canonical = HexNormalizer.isHexString(trimmed) ? HexNormalizer.normalize(trimmed, bytes) : value;
        return new FieldPart(label, value, canonical, name);
    }

    /**
     * A part holding a hex value of any length, compared as lowercase hex.
     * @param label what the part is
     * @param value the part
     * @return the part
     */
    static FieldPart hex(String label, String value) {
        String trimmed = value.trim();
        return new FieldPart(label, value,
                HexNormalizer.isHexString(trimmed) ? HexNormalizer.normalize(trimmed) : value, Optional.empty());
    }

    /**
     * A part holding a PCI vendor ID, compared as the ID even when given as the vendor's name.
     * @param label what the part is
     * @param value the part
     * @param names the lookups
     * @return the part
     */
    static FieldPart pciVendor(String label, String value, Names names) {
        String trimmed = value.trim();
        String id = names.pci().canonicalVendorId(trimmed).orElse(trimmed);
        return new FieldPart(label, value, id, names.vendor(id));
    }
}
