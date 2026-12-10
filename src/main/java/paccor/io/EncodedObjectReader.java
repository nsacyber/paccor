package paccor.io;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import lombok.extern.java.Log;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509AttributeCertificateHolder;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;
import org.bouncycastle.util.io.pem.PemWriter;

/**
 * Reads certificates, attribute certificates, CRLs, and keys from DER or PEM files or bytes.
 * <p>
 * PEM input may hold any number of blocks, and text around them is ignored. Each block is decoded according to its
 * label. A certificate block whose content is the other kind of certificate (an attribute certificate labeled
 * {@code CERTIFICATE}, or the reverse) is still read and marked as relabeled. Input without PEM blocks is decoded
 * as DER of the expected type.
 * <p>
 * Lookups such as {@link #certificate(File)} return the first object of the requested type, so a file may bundle
 * other objects, such as a certificate with its intermediate CA. Problems are reported in the {@link DecodedBlock}s returned by
 * {@link #read(byte[])}, not thrown.
 */
@Log
public final class EncodedObjectReader {
    private static final Set<String> PUBLIC_KEY_CERTIFICATE_LABELS = Set.of(PemType.CERTIFICATE.label(), "X509 CERTIFICATE");
    private static final List<PemType> CERTIFICATE_TYPES = List.of(PemType.ATTRIBUTE_CERTIFICATE, PemType.CERTIFICATE);

    private EncodedObjectReader() {}

    /**
     * Read every block, decoding DER input as an attribute certificate or a public key certificate.
     * @param bytes DER or PEM input
     * @return the blocks in input order; empty if the input is empty or nothing could be decoded
     */
    public static List<DecodedBlock> read(byte[] bytes) {
        return read(bytes, CERTIFICATE_TYPES);
    }

    /**
     * Read every block of the input, decoding DER input as the given type.
     * @param bytes DER or PEM input
     * @param derType how to decode input that is not PEM
     * @return the blocks in input order; empty if the input is empty or nothing could be decoded
     */
    public static List<DecodedBlock> read(byte[] bytes, PemType derType) {
        return read(bytes, List.of(derType));
    }

    /**
     * Read every block of a file, decoding DER input as an attribute certificate or a public key certificate.
     * @param file DER or PEM file
     * @return the blocks in input order; a single failed block if the file cannot be read
     */
    public static List<DecodedBlock> read(File file) {
        return read(file, CERTIFICATE_TYPES);
    }

    /**
     * Read every block of a file, decoding DER input as the given type.
     * @param file DER or PEM file
     * @param derType how to decode input that is not PEM
     * @return the blocks in input order; a single failed block if the file cannot be read
     */
    public static List<DecodedBlock> read(File file, PemType derType) {
        return read(file, List.of(derType));
    }

    /**
     * Read the first public key certificate of a file.
     * @param file DER or PEM file
     * @return the first public key certificate in the file
     */
    public static Optional<X509CertificateHolder> certificate(File file) {
        return first(file, X509CertificateHolder.class, List.of(PemType.CERTIFICATE));
    }

    /**
     * Read the first attribute certificate of a file.
     * @param file DER or PEM file
     * @return the first attribute certificate in the file
     */
    public static Optional<X509AttributeCertificateHolder> attributeCertificate(File file) {
        return first(file, X509AttributeCertificateHolder.class, List.of(PemType.ATTRIBUTE_CERTIFICATE));
    }

    /**
     * Read the first private key of a file.
     * @param file DER or PEM file holding a PKCS#8, RSA, EC, or DSA private key
     * @return the first private key in the file
     */
    public static Optional<PrivateKeyInfo> privateKey(File file) {
        return first(file, PrivateKeyInfo.class, PemType.PRIVATE_KEYS);
    }

    /**
     * Read the first public key of a file.
     * @param file DER or PEM file holding a SubjectPublicKeyInfo
     * @return the first public key in the file
     */
    public static Optional<SubjectPublicKeyInfo> publicKey(File file) {
        return first(file, SubjectPublicKeyInfo.class, List.of(PemType.PUBLIC_KEY));
    }

    /**
     * Read every public key certificate of several files.
     * @param files DER or PEM files; unreadable files are skipped
     * @return every public key certificate in the files, in order
     */
    public static List<X509CertificateHolder> certificates(Collection<File> files) {
        return all(files, X509CertificateHolder.class, PemType.CERTIFICATE);
    }

    /**
     * Read every CRL of several files.
     * @param files DER or PEM files; unreadable files are skipped
     * @return every CRL in the files, in order
     */
    public static List<X509CRLHolder> crls(Collection<File> files) {
        return all(files, X509CRLHolder.class, PemType.X509_CRL);
    }

    private static <T> Optional<T> first(File file, Class<T> type, List<PemType> derTypes) {
        return read(file, derTypes).stream()
                .flatMap(block -> block.as(type).stream())
                .findFirst();
    }

    private static <T> List<T> all(Collection<File> files, Class<T> type, PemType derType) {
        return Optional.ofNullable(files).orElse(List.of()).stream()
                .filter(Objects::nonNull)
                .flatMap(file -> read(file, derType).stream())
                .flatMap(block -> block.as(type).stream())
                .toList();
    }

    private static List<DecodedBlock> read(File file, List<PemType> derTypes) {
        return readBytes(file)
                .map(bytes -> read(bytes, derTypes))
                .orElseGet(() -> List.of(DecodedBlock.failed(0, DecodedBlock.UNKNOWN_LABEL, "could not read file " + file)));
    }

    private static Optional<byte[]> readBytes(File file) {
        try {
            return Optional.of(Files.readAllBytes(file.toPath()));
        } catch (IOException | RuntimeException e) {
            log.fine(() -> "Could not read " + file + ": " + e.getMessage());
            return Optional.empty();
        }
    }

    private static List<DecodedBlock> read(byte[] bytes, List<PemType> derTypes) {
        return Optional.ofNullable(bytes)
                .filter(input -> input.length > 0)
                .map(input -> Optional.of(readPem(input))
                        .filter(blocks -> !blocks.isEmpty())
                        .orElseGet(() -> decodeDer(input, derTypes).stream().toList()))
                .orElse(List.of());
    }

    private static Optional<DecodedBlock> decodeDer(byte[] bytes, List<PemType> derTypes) {
        return derTypes.stream()
                .map(type -> decodeAs(type, bytes))
                .flatMap(Optional::stream)
                .findFirst()
                .map(value -> DecodedBlock.decoded(0, DecodedBlock.DER_LABEL, value));
    }

    private static Optional<Object> decodeAs(PemType type, byte[] der) {
        return switch (type) {
            case ATTRIBUTE_CERTIFICATE -> parseAttributeCertificate(der);
            case CERTIFICATE -> parsePublicKeyCertificate(der);
            default -> Optional.ofNullable(decodeWithPemParser(0, new PemObject(type.label(), der)).value());
        };
    }

    private static List<DecodedBlock> readPem(byte[] bytes) {
        List<DecodedBlock> blocks = new ArrayList<>();
        try (PemReader reader = new PemReader(new InputStreamReader(new ByteArrayInputStream(bytes), StandardCharsets.US_ASCII))) {
            PemObject block;
            while ((block = reader.readPemObject()) != null) {
                blocks.add(decode(blocks.size(), block));
            }
        } catch (IOException | RuntimeException e) {
            // Keep the blocks read before the malformed one.
            blocks.add(DecodedBlock.failed(blocks.size(), DecodedBlock.UNKNOWN_LABEL, "malformed PEM: " + e.getMessage()));
        }
        return List.copyOf(blocks);
    }

    private static DecodedBlock decode(int index, PemObject block) {
        String label = block.getType();
        boolean attributeLabel = PemType.ATTRIBUTE_CERTIFICATE.label().equals(label);
        return attributeLabel || PUBLIC_KEY_CERTIFICATE_LABELS.contains(label)
                ? decodeCertificate(index, label, block.getContent(), attributeLabel)
                : decodeWithPemParser(index, block);
    }

    private static DecodedBlock decodeCertificate(int index, String label, byte[] content, boolean attributeLabel) {
        Optional<Object> asLabeled = attributeLabel ? parseAttributeCertificate(content) : parsePublicKeyCertificate(content);
        return asLabeled
                .map(certificate -> DecodedBlock.decoded(index, label, certificate))
                .or(() -> (attributeLabel ? parsePublicKeyCertificate(content) : parseAttributeCertificate(content))
                        .map(certificate -> relabeled(index, label, certificate)))
                .orElseGet(() -> DecodedBlock.failed(index, label, "content is not a valid " + label));
    }

    private static DecodedBlock relabeled(int index, String label, Object certificate) {
        String actual = certificate instanceof X509AttributeCertificateHolder
                ? PemType.ATTRIBUTE_CERTIFICATE.label()
                : PemType.CERTIFICATE.label();
        log.warning("PEM block " + index + " is labeled " + label + " but contains a " + actual
                + "; reading it as a " + actual + ".");
        return new DecodedBlock(index, label, certificate, true, null);
    }

    private static Optional<Object> parseAttributeCertificate(byte[] der) {
        try {
            return Optional.of(new X509AttributeCertificateHolder(der));
        } catch (IOException | RuntimeException e) {
            return Optional.empty();
        }
    }

    private static Optional<Object> parsePublicKeyCertificate(byte[] der) {
        try {
            return Optional.of(new X509CertificateHolder(der));
        } catch (IOException | RuntimeException e) {
            return Optional.empty();
        }
    }

    /**
     * Keys, CRLs, and other types are decoded by BouncyCastle's PEMParser, headers included.
     */
    private static DecodedBlock decodeWithPemParser(int index, PemObject block) {
        try (PEMParser parser = new PEMParser(new StringReader(encode(block)))) {
            return Optional.ofNullable(parser.readObject())
                    .map(value -> DecodedBlock.decoded(index, block.getType(), value))
                    .orElseGet(() -> DecodedBlock.failed(index, block.getType(), "not decoded"));
        } catch (IOException | RuntimeException e) {
            return DecodedBlock.failed(index, block.getType(), "content is not a valid " + block.getType()
                    + Optional.ofNullable(e.getMessage()).map(message -> ": " + message).orElse(""));
        }
    }

    private static String encode(PemObject block) throws IOException {
        StringWriter text = new StringWriter();
        try (PemWriter writer = new PemWriter(text)) {
            writer.writeObject(block);
        }
        return text.toString();
    }
}
