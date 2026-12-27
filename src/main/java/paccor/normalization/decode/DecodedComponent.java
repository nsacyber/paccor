package paccor.normalization.decode;

import java.util.List;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.normalization.registry.ComponentClassRegistry;

/**
 * A component with its class and fields read as its component class registry defines them, and named with pci.ids,
 * the IEEE company IDs, the private enterprise numbers, and the component class tables.
 * @param registryOid the componentClassRegistry; null for a component without a class
 * @param classValue the componentClassValue as eight hex digits; null for a component without a class
 * @param classNames the names of the class, most general first, such as {@code Network Adapter},
 *                   {@code Ethernet Adapter}; empty if unknown
 * @param classParts values the class holds besides its kind, such as the Firmware Characteristics Extension Bytes of
 *                   an SMBIOS BIOS
 * @param fields the component's fields, such as its manufacturer, model, serial, revision, manufacturer ID and
 *               addresses
 */
public record DecodedComponent(ASN1ObjectIdentifier registryOid, String classValue, List<String> classNames,
                               List<FieldPart> classParts, List<DecodedField> fields) {

    /**
     * Copies the lists, so the component cannot change after it is made.
     */
    public DecodedComponent {
        classNames = List.copyOf(classNames);
        classParts = List.copyOf(classParts);
        fields = List.copyOf(fields);
    }

    /**
     * The component class registry.
     * @return the registry; empty for a component without a class or of a registry paccor does not know
     */
    public Optional<ComponentClassRegistry> registry() {
        return ComponentClassRegistry.of(registryOid);
    }

    /**
     * The field of a trait category.
     * @param category the trait category, such as {@code tcgTrCatComponentModel}
     * @return the first field of the category, if the component has one
     */
    public Optional<DecodedField> field(ASN1ObjectIdentifier category) {
        return fields.stream().filter(field -> field.category().equals(category)).findFirst();
    }
}
