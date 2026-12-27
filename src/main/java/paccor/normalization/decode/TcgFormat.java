package paccor.normalization.decode;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.normalization.HexNormalizer;
import paccor.normalization.registry.ComponentClassTables;
import paccor.tcg.credential.TCGObjectIdentifier;

/**
 * The TCG Component Class Registry, and components without a class or of a registry paccor does not know. The
 * registry, section 3, says "The componentClassValue is defined as a 4-byte OCTET STRING where the two most
 * significant bytes are the component category, and the two least significant bytes are the component
 * sub-category." It does not define the content of the other fields, so they are compared as they are. A
 * manufacturer and model that are four digit hex IDs are named as PCI vendor and device IDs, as a platform
 * certificate often holds for a network adapter.
 */
final class TcgFormat extends RegistryFormat {

    private static final int CATEGORY_MASK = 0xFFFF0000;

    private static final int SUB_CATEGORY_MASK = 0x0000FFFF;

    private static final int PCI_ID_DIGITS = 4;

    private final boolean tcgClasses;

    /**
     * Reads components of the TCG registry, or of no or another registry.
     * @param tcgClasses whether class values are those of the TCG registry
     */
    TcgFormat(boolean tcgClasses) {
        this.tcgClasses = tcgClasses;
    }

    @Override
    List<String> classNames(int classValue, Names names) {
        List<String> classNames = new ArrayList<>();
        if (tcgClasses) {
            int category = classValue & CATEGORY_MASK;
            names.tables().categoryName(ComponentClassTables.TCG, category).ifPresent(name -> {
                classNames.add(name);
                names.tables().typeName(ComponentClassTables.TCG, category, classValue & SUB_CATEGORY_MASK)
                        .ifPresent(classNames::add);
            });
        }
        return classNames;
    }

    @Override
    Optional<DecodedField> field(ASN1ObjectIdentifier category, String label, String value,
                                 ComponentFields component, Names names) {
        String trimmed = value.trim();
        if (TCGObjectIdentifier.tcgTrCatComponentManufacturer.equals(category)
                && HexNormalizer.isHexDigits(trimmed, PCI_ID_DIGITS)) {
            return Optional.of(DecodedField.single(category, label,
                    new FieldPart(label, value, value, names.vendor(trimmed))));
        }
        String manufacturer = Optional.ofNullable(component.manufacturer()).map(String::trim).orElse("");
        if (TCGObjectIdentifier.tcgTrCatComponentModel.equals(category)
                && HexNormalizer.isHexDigits(trimmed, PCI_ID_DIGITS)
                && HexNormalizer.isHexDigits(manufacturer, PCI_ID_DIGITS)) {
            return Optional.of(DecodedField.single(category, label,
                    new FieldPart(label, value, value, names.device(manufacturer, trimmed))));
        }
        return Optional.empty();
    }
}
