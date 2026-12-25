package paccor.normalization.decode;

import java.util.Optional;

/**
 * A part of a component field, such as the Vendor ID within a PCIe componentManufacturer,
 * {@code Val(Vendor ID Register) | ":" | Val(Subsystem Vendor ID Register) | ":" | VPD_str(MN)}.
 * @param label what the part is, such as {@code Vendor}
 * @param value the part as the field holds it
 * @param canonical the part in the form components are compared by, such as lowercase hex with leading zeros
 * @param name what the value names or means, such as the vendor's name in pci.ids; empty if unknown
 */
public record FieldPart(String label, String value, String canonical, Optional<String> name) {
    /**
     * Requires the label and value; a missing canonical form is the value.
     */
    public FieldPart {
        label = label == null ? "" : label;
        value = value == null ? "" : value;
        canonical = canonical == null ? value : canonical;
        name = name == null ? Optional.empty() : name.filter(text -> !text.isBlank());
    }

    /**
     * A part compared as it is found without translation.
     * @param label what the part is
     * @param value the part
     * @return the part
     */
    public static FieldPart of(String label, String value) {
        return new FieldPart(label, value, value, Optional.empty());
    }

    /**
     * Whether the field holds nothing for this part.
     * @return true if the value is empty
     */
    public boolean isEmpty() {
        return value.isBlank();
    }

    /**
     * The part as people read it.
     * @return the name, or else the value
     */
    public String readable() {
        return name.orElse(value);
    }
}
