package paccor.normalization.decode;

import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * A component field split into the parts its component class registry defines, such as the vendor, subsystem vendor
 * and VPD manufacturer of a PCIe componentManufacturer. A field the registry does not define, or that does not have
 * the registry's form, is a single part holding the whole value.
 * @param category the trait category of the field, such as {@code tcgTrCatComponentManufacturer}
 * @param label what the field is, such as {@code Manufacturer}
 * @param raw the field as the component holds it
 * @param parts the parts, in the order the registry joins them
 * @param primary the index of the part that best identifies the component, such as the VPD serial number over the
 *                EUI-64 of a PCIe componentSerial; -1 if every part is empty
 */
public record DecodedField(ASN1ObjectIdentifier category, String label, String raw, List<FieldPart> parts,
                           int primary) {

    private static final String DELIMITER = ":";

    /**
     * Copies the parts, so the field cannot change after it is made.
     */
    public DecodedField {
        raw = raw == null ? "" : raw;
        parts = List.copyOf(parts);
        primary = primary >= 0 && primary < parts.size() ? primary : -1;
    }

    /**
     * A field of a single part.
     * @param category the trait category
     * @param label what the field is
     * @param part the part
     * @return the field
     */
    public static DecodedField single(ASN1ObjectIdentifier category, String label, FieldPart part) {
        return new DecodedField(category, label, part.value(), List.of(part), part.isEmpty() ? -1 : 0);
    }

    /**
     * A field of parts that the registry joins with colons, with the first non-empty part in the preferred order
     * as the primary part.
     * @param category the trait category
     * @param label what the field is
     * @param raw the field
     * @param parts the parts, in the order the registry joins them
     * @param preferred indexes of parts, most identifying first
     * @return the field
     */
    public static DecodedField of(ASN1ObjectIdentifier category, String label, String raw, List<FieldPart> parts,
                                  int... preferred) {
        int primary = IntStream.of(preferred)
                .filter(index -> index < parts.size() && !parts.get(index).isEmpty())
                .findFirst()
                .orElse(-1);
        return new DecodedField(category, label, raw, parts, primary);
    }

    /**
     * The part that best identifies the component.
     * @return the primary part; empty if every part is empty
     */
    public Optional<FieldPart> primaryPart() {
        return primary < 0 ? Optional.empty() : Optional.of(parts.get(primary));
    }

    /**
     * The parts other than the primary part that hold a value.
     * @return the other non-empty parts, in order
     */
    public List<FieldPart> otherParts() {
        return IntStream.range(0, parts.size())
                .filter(index -> index != primary)
                .mapToObj(parts::get)
                .filter(part -> !part.isEmpty())
                .toList();
    }

    /**
     * The field in the form components are compared by. The canonical forms joined with colons.
     * @return the canonical field
     */
    public String canonical() {
        return parts.size() == 1
                ? parts.get(0).canonical()
                : parts.stream().map(FieldPart::canonical).collect(Collectors.joining(DELIMITER));
    }
}
