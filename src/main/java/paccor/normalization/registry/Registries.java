package paccor.normalization.registry;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.BinaryOperator;
import java.util.function.Supplier;
import java.util.logging.Logger;
import java.util.stream.Stream;
import lombok.Builder;
import lombok.Singular;
import paccor.normalization.pci.PciIdsRegistry;

/**
 * The registry data paccor names and normalizes component identifiers with. Each {@link RegistryFile} is read from
 * every copy found, in this order:
 * <ol>
 *     <li>a file named for it, such as with {@code PCI_IDS_PATH} for pci.ids</li>
 *     <li>the registry directories, in the order given, such as those of {@value #DIRECTORIES_PROPERTY}</li>
 *     <li>the copies Linux distributions install, such as {@code /usr/share/hwdata/pci.ids}</li>
 *     <li>the copy bundled with paccor</li>
 * </ol>
 * A lookup uses the first copy that has the entry, so a copy only needs the entries it adds or changes. Each file is
 * read once when first used.
 */
public final class Registries {

    /**
     * The system property naming registry directories, separated by the platform's path separator.
     */
    public static final String DIRECTORIES_PROPERTY = "paccor.registry.dirs";

    /**
     * The system property naming a pci.ids file, read before any other copy.
     */
    public static final String PCI_IDS_PROPERTY = "PCI_IDS_PATH";

    private static final Logger LOG = Logger.getLogger(Registries.class.getName());

    private static final String GZIP_SUFFIX = ".gz";

    private static volatile Registries shared;

    private final List<Path> directories;

    private final Map<RegistryFile, Path> files;

    private final boolean skipSystemFiles;

    private final Lazy<PciIdsRegistry> pciIds;

    private final Lazy<IeeeCompanyIds> companyIds;

    private final Lazy<EnterpriseNumbers> enterpriseNumbers;

    private final Lazy<ComponentClassTables> componentClasses;

    private Registries(List<Path> directories, Map<RegistryFile, Path> files, boolean skipSystemFiles) {
        this.directories = List.copyOf(directories);
        this.files = Map.copyOf(files);
        this.skipSystemFiles = skipSystemFiles;
        this.pciIds = new Lazy<>(() -> load(RegistryFile.PCI_IDS, PciIdsRegistry::parse,
                PciIdsRegistry::withFallback, PciIdsRegistry.empty()));
        this.companyIds = new Lazy<>(() -> load(RegistryFile.IEEE_OUI, IeeeCompanyIds::parse,
                IeeeCompanyIds::withFallback, load(RegistryFile.IEEE_CID, IeeeCompanyIds::parse,
                        IeeeCompanyIds::withFallback, IeeeCompanyIds.empty())));
        this.enterpriseNumbers = new Lazy<>(() -> load(RegistryFile.ENTERPRISE_NUMBERS, EnterpriseNumbers::parse,
                EnterpriseNumbers::withFallback, EnterpriseNumbers.empty()));
        this.componentClasses = new Lazy<>(() -> load(RegistryFile.COMPONENT_CLASSES, ComponentClassTables::parse,
                ComponentClassTables::withFallback, ComponentClassTables.empty()));
    }

    /**
     * Configures registry data. Start with {@code Registries.builder()}.
     * @param directories registry directories, holding copies named as {@link RegistryFile#fileName()} names, with or
     *                    without a {@code .gz} suffix; searched in order
     * @param files a copy of a registry data file to read before the directories
     * @param skipSystemFiles leave out the copies Linux distributions install, such as for output that must not
     *                        depend on the host
     * @return the registry data
     */
    @Builder(builderMethodName = "builder", builderClassName = "Options")
    @SuppressWarnings("unused") // Called by the Lombok builder.
    private static Registries create(@Singular List<Path> directories, @Singular Map<RegistryFile, Path> files,
                                     boolean skipSystemFiles) {
        return new Registries(directories, files, skipSystemFiles);
    }

    /**
     * The registry data paccor uses when it is not given any: the shared data an application set with
     * {@link #setShared(Registries)}, or else the copies named by the {@value #PCI_IDS_PROPERTY} and
     * {@value #DIRECTORIES_PROPERTY} system properties, then the system and bundled copies.
     * @return the shared registry data
     */
    public static Registries get() {
        Registries current = shared;
        if (current == null) {
            synchronized (Registries.class) {
                current = shared;
                if (current == null) {
                    shared = current = fromSystemProperties();
                }
            }
        }
        return current;
    }

    /**
     * Sets the registry data paccor uses when it is not given any, such as for an application that keeps its own
     * registry directory.
     * @param registries the registry data; null to read the system properties again on next use
     */
    public static void setShared(Registries registries) {
        shared = registries;
    }

    /**
     * Only the copies bundled with paccor.
     * @return the bundled registry data
     */
    public static Registries bundled() {
        return builder().skipSystemFiles(true).build();
    }

    private static Registries fromSystemProperties() {
        Options options = builder();
        Optional.ofNullable(System.getProperty(PCI_IDS_PROPERTY))
                .filter(path -> !path.isBlank())
                .ifPresent(path -> options.file(RegistryFile.PCI_IDS, Path.of(path)));
        Optional.ofNullable(System.getProperty(DIRECTORIES_PROPERTY)).stream()
                .flatMap(dirs -> Arrays.stream(dirs.split(File.pathSeparator)))
                .filter(dir -> !dir.isBlank())
                .map(Path::of)
                .forEach(options::directory);
        return options.build();
    }

    /**
     * The PCI IDs.
     * @return the vendor, device, subsystem and device class names of pci.ids
     */
    public PciIdsRegistry pciIds() {
        return pciIds.get();
    }

    /**
     * The IEEE company IDs.
     * @return the organizations of the MA-L (OUI) and CID assignments
     */
    public IeeeCompanyIds companyIds() {
        return companyIds.get();
    }

    /**
     * The private enterprise numbers.
     * @return the organizations of IANA's private enterprise numbers
     */
    public EnterpriseNumbers enterpriseNumbers() {
        return enterpriseNumbers.get();
    }

    /**
     * The component class tables.
     * @return the class value names of the TCG, SMBIOS and Storage component class registries
     */
    public ComponentClassTables componentClasses() {
        return componentClasses.get();
    }

    /**
     * The copies of a registry data file that are read, in the order lookups use them.
     * @param file the registry data file
     * @return the copies that exist, the bundled copy last
     */
    public List<RegistrySource> sources(RegistryFile file) {
        List<RegistrySource> sources = new ArrayList<>();
        Optional.ofNullable(files.get(file)).ifPresent(path -> sources.add(RegistrySource.of(file, path)));
        directories.stream()
                .flatMap(dir -> withGzip(dir.resolve(file.fileName())))
                .filter(Files::isRegularFile)
                .forEach(path -> sources.add(RegistrySource.of(file, path)));
        if (!skipSystemFiles) {
            file.systemPaths().stream()
                    .flatMap(Registries::withGzip)
                    .filter(Files::isRegularFile)
                    .forEach(path -> sources.add(RegistrySource.of(file, path)));
        }
        sources.add(RegistrySource.bundled(file));
        return List.copyOf(sources);
    }

    private static Stream<Path> withGzip(Path path) {
        return Stream.of(path, path.resolveSibling(path.getFileName() + GZIP_SUFFIX));
    }

    private <T> T load(RegistryFile file, Parser<T> parser, BinaryOperator<T> withFallback, T empty) {
        List<RegistrySource> sources = sources(file);
        T result = empty;
        for (int i = sources.size() - 1; i >= 0; i--) {
            RegistrySource source = sources.get(i);
            try (InputStream in = source.open()) {
                result = withFallback.apply(parser.parse(in), result);
            } catch (IOException | RuntimeException e) {
                LOG.warning(() -> "Could not read " + file.fileName() + " from " + source.description() + ": "
                        + e.getMessage());
            }
        }
        return result;
    }

    /**
     * Reads a copy of a registry data file.
     * @param <T> the registry
     */
    @FunctionalInterface
    private interface Parser<T> {
        /**
         * Reads a copy.
         * @param in the copy's content
         * @return the registry
         * @throws IOException if the content cannot be read
         */
        T parse(InputStream in) throws IOException;
    }

    /**
     * A value made when first used, once.
     * @param <T> the value
     */
    private static final class Lazy<T> {
        private final Supplier<T> supplier;
        private volatile T value;

        private Lazy(Supplier<T> supplier) {
            this.supplier = supplier;
        }

        private T get() {
            T current = value;
            if (current == null) {
                synchronized (this) {
                    current = value;
                    if (current == null) {
                        value = current = supplier.get();
                    }
                }
            }
            return current;
        }
    }
}
