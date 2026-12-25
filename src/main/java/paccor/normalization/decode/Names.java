package paccor.normalization.decode;

import java.util.List;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.normalization.pci.PciIdsRegistry;
import paccor.normalization.registry.ComponentClassTables;
import paccor.normalization.registry.Registries;

/**
 * The lookups a decoder uses to translate values.
 */
final class Names {

    private final PciIdsRegistry pci;

    private final Registries registries;

    private Names(PciIdsRegistry pci, Registries registries) {
        this.pci = pci;
        this.registries = registries;
    }

    /**
     * Names values with registry data.
     * @param registries the registry data
     * @return the lookups
     */
    static Names of(Registries registries) {
        return new Names(registries.pciIds(), registries);
    }

    /**
     * Names nothing: for canonical forms only.
     * @param pci the PCI IDs vendors given by name are read with
     * @return the lookups
     */
    static Names canonicalOnly(PciIdsRegistry pci) {
        return new Names(pci, null);
    }

    /**
     * The PCI IDs canonical vendor IDs are read with.
     * @return the PCI IDs
     */
    PciIdsRegistry pci() {
        return pci;
    }

    /**
     * A PCI vendor's name.
     * @param vendorId the vendor ID
     * @return the name, if known and naming
     */
    Optional<String> vendor(String vendorId) {
        return registries == null ? Optional.empty() : pci.vendorName(vendorId);
    }

    /**
     * A PCI device's name.
     * @param vendorId the vendor ID
     * @param deviceId the device ID
     * @return the name, if known and naming
     */
    Optional<String> device(String vendorId, String deviceId) {
        return registries == null ? Optional.empty() : pci.deviceName(vendorId, deviceId);
    }

    /**
     * A PCI subsystem's name.
     * @param vendorId the vendor ID
     * @param deviceId the device ID
     * @param subsystemVendorId the subsystem vendor ID
     * @param subsystemId the subsystem ID
     * @return the name, if known and naming
     */
    Optional<String> subsystem(String vendorId, String deviceId, String subsystemVendorId, String subsystemId) {
        return registries == null ? Optional.empty()
                : pci.subsystemName(vendorId, deviceId, subsystemVendorId, subsystemId);
    }

    /**
     * A PCI device class's names.
     * @param classCode the Class Code register as six hex digits
     * @return the names, most general first; empty if unknown or not naming
     */
    List<String> deviceClass(String classCode) {
        return registries == null ? List.of() : pci.deviceClassNames(classCode);
    }

    /**
     * The organization of an IEEE company ID.
     * @param companyId the OUI or CID
     * @return the organization, if publicly assigned and naming
     */
    Optional<String> company(String companyId) {
        return registries == null ? Optional.empty() : registries.companyIds().organization(companyId);
    }

    /**
     * The organization of a private enterprise number.
     * @param oid the private enterprise number OID
     * @return the organization, if assigned and naming
     */
    Optional<String> enterprise(ASN1ObjectIdentifier oid) {
        return registries == null ? Optional.empty() : registries.enterpriseNumbers().organization(oid);
    }

    /**
     * The component class tables.
     * @return the tables; empty tables when not naming
     */
    ComponentClassTables tables() {
        return registries == null ? ComponentClassTables.empty() : registries.componentClasses();
    }
}
