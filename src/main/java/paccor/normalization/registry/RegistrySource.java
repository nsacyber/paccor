package paccor.normalization.registry;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.zip.GZIPInputStream;

/**
 * A copy of a registry data file: a file on disk, or the resource bundled with paccor. A file compressed with gzip is
 * read as its content, as some distributions install {@code pci.ids.gz}.
 * @param file the registry data file this is a copy of
 * @param description where the copy is, for messages
 * @param path the file on disk; empty for the bundled resource
 */
public record RegistrySource(RegistryFile file, String description, Optional<Path> path) {

    private static final int GZIP_MAGIC_1 = 0x1f;

    private static final int GZIP_MAGIC_2 = 0x8b;

    private static final int MAGIC_LENGTH = 2;

    /**
     * A copy on disk.
     * @param file the registry data file
     * @param path the copy
     * @return the source
     */
    public static RegistrySource of(RegistryFile file, Path path) {
        return new RegistrySource(file, path.toString(), Optional.of(path));
    }

    /**
     * The copy bundled with paccor.
     * @param file the registry data file
     * @return the source
     */
    public static RegistrySource bundled(RegistryFile file) {
        return new RegistrySource(file, "paccor:" + file.resource(), Optional.empty());
    }

    /**
     * Opens the copy, decompressing it if it is compressed with gzip.
     * @return the content
     * @throws IOException if the copy cannot be read
     */
    public InputStream open() throws IOException {
        InputStream in = path.isPresent()
                ? Files.newInputStream(path.get())
                : Optional.ofNullable(RegistrySource.class.getClassLoader().getResourceAsStream(file.resource()))
                        .orElseThrow(() -> new IOException("Missing resource " + file.resource()));
        BufferedInputStream buffered = new BufferedInputStream(in);
        buffered.mark(MAGIC_LENGTH);
        boolean gzip = buffered.read() == GZIP_MAGIC_1 && buffered.read() == GZIP_MAGIC_2;
        buffered.reset();
        return gzip ? new GZIPInputStream(buffered) : buffered;
    }
}
