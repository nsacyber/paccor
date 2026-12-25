package paccor.normalization.registry;

import java.util.Arrays;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.tcg.credential.TCGObjectIdentifier;

/**
 * The component class registries a componentClassRegistry names.
 * <pre>
 * ComponentClassRegistry ::= OBJECT IDENTIFIER (
 *     tcg-registry-componentClass-tcg | tcg-registry-componentClass-ietf |
 *     tcg-registry-componentClass-dmtf | tcg-registry-componentClass-pcie |
 *     tcg-registry-componentClass-storage )  so far...
 * </pre>
 */
public enum ComponentClassRegistry {
    /**
     * tcg-registry-componentClass-tcg: the TCG Component Class Registry.
     */
    TCG(TCGObjectIdentifier.tcgRegistryComponentClassTcg, "TCG", "TCG Component Class Registry"),

    /**
     * tcg-registry-componentClass-ietf: the IETF registry.
     */
    IETF(TCGObjectIdentifier.tcgRegistryComponentClassIetf, "IETF", "IETF Registry"),

    /**
     * tcg-registry-componentClass-dmtf: the SMBIOS Component Class Registry, of SMBIOS structure types.
     */
    SMBIOS(TCGObjectIdentifier.tcgRegistryComponentClassDmtf, "SMBIOS", "SMBIOS Component Class Registry"),

    /**
     * tcg-registry-componentClass-pcie: the PCIe-based Component Class Registry.
     */
    PCIE(TCGObjectIdentifier.tcgRegistryComponentClassPcie, "PCIe", "PCIe-based Component Class Registry"),

    /**
     * tcg-registry-componentClass-storage: the Storage Component Class Registry, of ATA, SCSI and NVMe devices.
     */
    STORAGE(TCGObjectIdentifier.tcgRegistryComponentClassDisk, "Storage", "Storage Component Class Registry");

    private final ASN1ObjectIdentifier oid;

    private final String shortName;

    private final String title;

    ComponentClassRegistry(ASN1ObjectIdentifier oid, String shortName, String title) {
        this.oid = oid;
        this.shortName = shortName;
        this.title = title;
    }

    /**
     * The registry an OID names.
     * @param oid a componentClassRegistry, possibly null
     * @return the registry, if the OID is one of them
     */
    public static Optional<ComponentClassRegistry> of(ASN1ObjectIdentifier oid) {
        return Arrays.stream(values()).filter(registry -> registry.oid.equals(oid)).findFirst();
    }

    /**
     * The registry an OID names.
     * @param oid a componentClassRegistry in dotted form, possibly null
     * @return the registry, if the OID is one of them
     */
    public static Optional<ComponentClassRegistry> of(String oid) {
        return Arrays.stream(values()).filter(registry -> registry.oid.getId().equals(oid)).findFirst();
    }

    /**
     * The registry's OID.
     * @return the componentClassRegistry OID
     */
    public ASN1ObjectIdentifier oid() {
        return oid;
    }

    /**
     * The registry's short name.
     * @return the short name, such as {@code PCIe}
     */
    public String shortName() {
        return shortName;
    }

    /**
     * The registry's title.
     * @return the title, such as {@code PCIe-based Component Class Registry}
     */
    public String title() {
        return title;
    }
}
