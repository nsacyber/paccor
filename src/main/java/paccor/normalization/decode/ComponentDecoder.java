package paccor.normalization.decode;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.normalization.HexNormalizer;
import paccor.normalization.pci.PciIdsRegistry;
import paccor.normalization.registry.ComponentClassRegistry;
import paccor.normalization.registry.Registries;
import paccor.tcg.credential.ComponentAddress;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TraitMap;

/**
 * Reads a component's class and fields as its component class registry defines them. Each registry defines how a
 * field holds register values and IDs, sometimes several joined by colons. The decoder splits them into parts, gives
 * each the form components are compared by, and names them with the registry data.
 * <pre>
 *   ComponentClassRegistry ::= OBJECT IDENTIFIER (
 *       tcg-registry-componentClass-tcg | tcg-registry-componentClass-ietf |
 *       tcg-registry-componentClass-dmtf | tcg-registry-componentClass-pcie |
 *       tcg-registry-componentClass-storage )
 * </pre>
 * A field the registry does not define, or that does not have the registry's form, is a single part compared as it is.
 */
public final class ComponentDecoder {

    /**
     * The label of componentManufacturer.
     */
    public static final String MANUFACTURER = "Manufacturer";

    /**
     * The label of componentModel.
     */
    public static final String MODEL = "Model";

    /**
     * The label of componentSerial.
     */
    public static final String SERIAL = "Serial";

    /**
     * The label of componentRevision.
     */
    public static final String REVISION = "Revision";

    /**
     * The label of componentManufacturerId.
     */
    public static final String MANUFACTURER_ID = "Manufacturer ID";

    private static final Map<ASN1ObjectIdentifier, String> FIELDS = Map.of(
            TCGObjectIdentifier.tcgTrCatComponentManufacturer, MANUFACTURER,
            TCGObjectIdentifier.tcgTrCatComponentModel, MODEL,
            TCGObjectIdentifier.tcgTrCatComponentSerial, SERIAL,
            TCGObjectIdentifier.tcgTrCatComponentRevision, REVISION);

    private static final List<ASN1ObjectIdentifier> FIELD_ORDER = List.of(
            TCGObjectIdentifier.tcgTrCatComponentManufacturer,
            TCGObjectIdentifier.tcgTrCatComponentModel,
            TCGObjectIdentifier.tcgTrCatComponentSerial,
            TCGObjectIdentifier.tcgTrCatComponentRevision);

    private static final Map<ASN1ObjectIdentifier, String> ADDRESS_TYPES = Map.of(
            TCGObjectIdentifier.tcgAddressEthernetMac, "Ethernet MAC address",
            TCGObjectIdentifier.tcgAddressWlanMac, "WLAN MAC address",
            TCGObjectIdentifier.tcgAddressBluetoothMac, "Bluetooth MAC address");

    private static final int MAC_DIGITS = 12;

    private static final int OUI_DIGITS = 6;

    private static final RegistryFormat TCG = new TcgFormat(true);

    private static final RegistryFormat OTHER = new TcgFormat(false);

    private static final RegistryFormat SMBIOS = new SmbiosFormat();

    private static final RegistryFormat PCIE = new PcieFormat();

    private static final RegistryFormat STORAGE = new StorageFormat();

    private final Names names;

    /**
     * Decodes with the given registry data.
     * @param registries the registry data
     */
    public ComponentDecoder(Registries registries) {
        this.names = Names.of(registries);
    }

    /**
     * Decodes with the shared registry data, {@link Registries#get()}.
     * @return the decoder
     */
    public static ComponentDecoder shared() {
        return new ComponentDecoder(Registries.get());
    }

    /**
     * Decodes a component.
     * @param component the component's traits
     * @return the decoded component
     */
    public DecodedComponent decode(TraitMap component) {
        return decode(ComponentFields.from(component));
    }

    /**
     * Decodes a component.
     * @param component the component's fields
     * @return the decoded component
     */
    public DecodedComponent decode(ComponentFields component) {
        RegistryFormat format = format(component.registry());
        Optional<Integer> classValue = RegistryFormat.classValue(component);
        List<DecodedField> fields = new ArrayList<>();
        FIELD_ORDER.forEach(category -> Optional.ofNullable(component.field(category))
                .map(value -> field(format, category, value, component, names))
                .ifPresent(fields::add));
        Optional.ofNullable(component.manufacturerId())
                .map(oid -> DecodedField.single(TCGObjectIdentifier.tcgTrCatPen, MANUFACTURER_ID,
                        new FieldPart("Private enterprise number", oid.getId(), oid.getId(), names.enterprise(oid))))
                .ifPresent(fields::add);
        component.addresses().stream().map(this::address).forEach(fields::add);
        return new DecodedComponent(
                component.registry(),
                component.classValue(),
                classValue.map(value -> format.classNames(value, names)).orElse(List.of()),
                classValue.map(value -> format.classParts(value, names)).orElse(List.of()),
                fields);
    }

    /**
     * The form a field is compared by without translation.
     * @param registry the field's traitRegistry
     * @param classValue the component's componentClassValue as hex digits; null if unknown, in which case fields
     *                   whose form depends on the class are compared as they are
     * @param category the field's trait category
     * @param value the field
     * @param pci the PCI IDs a vendor given by name is read as its ID with
     * @return the decoded field; empty if the registry does not define the field or the value does not have the
     *         registry's form
     */
    public static Optional<DecodedField> canonical(ASN1ObjectIdentifier registry, String classValue,
                                                   ASN1ObjectIdentifier category, String value,
                                                   PciIdsRegistry pci) {
        if (value == null || !FIELDS.containsKey(category)) {
            return Optional.empty();
        }
        ComponentFields component = new ComponentFields(registry, classValue, null, null, null, null, null,
                List.of());
        return format(registry).field(category, FIELDS.get(category), value, component, Names.canonicalOnly(pci));
    }

    private static DecodedField field(RegistryFormat format, ASN1ObjectIdentifier category, String value,
                                      ComponentFields component, Names names) {
        String label = FIELDS.get(category);
        return format.field(category, label, value, component, names)
                .orElseGet(() -> DecodedField.single(category, label, FieldPart.of(label, value)));
    }

    private DecodedField address(ComponentAddress address) {
        String label = Optional.ofNullable(ADDRESS_TYPES.get(address.getAddressType()))
                .orElseGet(() -> address.getAddressType().getId());
        String value = address.getAddressValue().getString();
        String digits = HexNormalizer.removeSeparators(value);
        List<FieldPart> parts = new ArrayList<>();
        parts.add(new FieldPart("Address", value, null, HexNormalizer.formatOctets(value, ":")));
        if (HexNormalizer.isHexDigits(digits, MAC_DIGITS)) {
            String oui = digits.substring(0, OUI_DIGITS);
            parts.add(new FieldPart("IEEE OUI", oui, oui.toLowerCase(Locale.ROOT), names.company(oui)));
        }
        return DecodedField.of(TCGObjectIdentifier.tcgTrCatNetworkMac, label, value, parts, 0);
    }

    private static RegistryFormat format(ASN1ObjectIdentifier registry) {
        return ComponentClassRegistry.of(registry).map(known -> switch (known) {
            case TCG -> TCG;
            case SMBIOS -> SMBIOS;
            case PCIE -> PCIE;
            case STORAGE -> STORAGE;
            case IETF -> OTHER;
        }).orElse(OTHER);
    }
}
