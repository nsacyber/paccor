package paccor.normalization.registry;

import java.nio.file.Path;
import java.util.List;

/**
 * The registry data files paccor reads to name and normalize component identifiers. Each is bundled with paccor, and
 * may also be read from the system or from a directory the caller names; see {@link Registries}.
 */
public enum RegistryFile {
    /**
     * The PCI ID Repository's list of vendor, device, subsystem and device class IDs.
     */
    PCI_IDS("pci.ids", List.of(
            Path.of("/usr/share/hwdata/pci.ids"),
            Path.of("/usr/share/misc/pci.ids"),
            Path.of("/usr/share/pci.ids"))),

    /**
     * The IEEE Registration Authority's public listing of MAC Address Block Large (MA-L) assignments, the 24-bit
     * Organizationally Unique Identifiers.
     */
    IEEE_OUI("oui.csv", List.of(Path.of("/usr/share/ieee-data/oui.csv"))),

    /**
     * The IEEE Registration Authority's public listing of Company ID (CID) assignments.
     */
    IEEE_CID("cid.csv", List.of(Path.of("/usr/share/ieee-data/cid.csv"))),

    /**
     * IANA's SMI Network Management Private Enterprise Codes.
     */
    ENTERPRISE_NUMBERS("enterprise-numbers", List.of()),

    /**
     * The names of the class values of the TCG, SMBIOS and Storage component class registries, and of the SMBIOS
     * structure values those registries reference.
     */
    COMPONENT_CLASSES("component-class.json", List.of());

    private static final String RESOURCE_DIRECTORY = "paccor/registry/";

    private final String fileName;

    private final List<Path> systemPaths;

    RegistryFile(String fileName, List<Path> systemPaths) {
        this.fileName = fileName;
        this.systemPaths = systemPaths;
    }

    /**
     * The file's name, as it is looked for in a registry directory.
     * @return the file name, such as {@code pci.ids}
     */
    public String fileName() {
        return fileName;
    }

    /**
     * Where Linux distributions install the file, in the order they are tried.
     * @return the system paths; empty if no distribution installs it
     */
    public List<Path> systemPaths() {
        return systemPaths;
    }

    /**
     * The class path resource of the copy bundled with paccor.
     * @return the resource name
     */
    public String resource() {
        return RESOURCE_DIRECTORY + fileName;
    }
}
