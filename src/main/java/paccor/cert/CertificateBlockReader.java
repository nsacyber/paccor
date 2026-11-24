package paccor.cert;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import lombok.extern.java.Log;
import org.bouncycastle.cert.X509AttributeCertificateHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;

/**
 * Reads every certificate contained in DER or PEM input.
 * <p>
 * PEM blocks are read according to their label. If a label does not match a certificate block's content,
 * the content is still read and is marked as relabelled. Non-certificate blocks (keys, CRLs) are reported but
 * not decoded.
 */
@Log
public final class CertificateBlockReader {
    /** Label used for input that was not PEM. */
    public static final String DER_LABEL = "DER";
    private static final String AC_LABEL = "ATTRIBUTE CERTIFICATE";
    private static final Set<String> PKC_LABELS = Set.of("CERTIFICATE", "X509 CERTIFICATE");

    private CertificateBlockReader() {}

    /**
     * One DER object or PEM block from the input.
     * @param index position in the input, starting at 0
     * @param label PEM label, or {@link #DER_LABEL}
     * @param certificate decoded {@link X509AttributeCertificateHolder} or {@link X509CertificateHolder}, or null
     * @param relabeled true if the content was decoded differently than its label states
     * @param problem why the block could not be decoded, or null
     */
    public record DecodedBlock(int index, String label, Object certificate, boolean relabeled, String problem) {
        public Optional<X509AttributeCertificateHolder> attributeCertificate() {
            return Optional.ofNullable(certificate)
                    .filter(X509AttributeCertificateHolder.class::isInstance)
                    .map(X509AttributeCertificateHolder.class::cast);
        }

        public Optional<X509CertificateHolder> publicKeyCertificate() {
            return Optional.ofNullable(certificate)
                    .filter(X509CertificateHolder.class::isInstance)
                    .map(X509CertificateHolder.class::cast);
        }

        public Optional<String> problemDetail() {
            return Optional.ofNullable(problem);
        }

        /**
         * @return a one-line description of the block
         */
        public String describe() {
            String content = attributeCertificate().map(ac -> "attribute certificate")
                    .or(() -> publicKeyCertificate().map(pkc -> "public key certificate"))
                    .orElseGet(() -> problemDetail().orElse("not decoded"));
            return "#" + index + " [" + label + "] " + content + (relabeled ? " (label does not match content)" : "");
        }
    }

    /**
     * @param bytes DER or PEM input
     * @return the blocks in input order; empty if the input is neither a DER certificate nor contains PEM blocks
     */
    public static List<DecodedBlock> read(byte[] bytes) {
        return Optional.ofNullable(bytes)
                .filter(input -> input.length > 0)
                .map(input -> decodeDer(input).map(List::of).orElseGet(() -> readPem(input)))
                .orElse(List.of());
    }

    private static Optional<DecodedBlock> decodeDer(byte[] bytes) {
        return parseAttributeCertificate(bytes)
                .or(() -> parsePublicKeyCertificate(bytes))
                .map(certificate -> new DecodedBlock(0, DER_LABEL, certificate, false, null));
    }

    private static List<DecodedBlock> readPem(byte[] bytes) {
        List<DecodedBlock> blocks = new ArrayList<>();
        try (PemReader reader = new PemReader(new InputStreamReader(new ByteArrayInputStream(bytes), StandardCharsets.US_ASCII))) {
            PemObject block;
            while ((block = reader.readPemObject()) != null) {
                blocks.add(decodePem(blocks.size(), block.getType(), block.getContent()));
            }
        } catch (IOException | RuntimeException e) {
            // Keep the blocks read before the malformed one.
            blocks.add(new DecodedBlock(blocks.size(), "?", null, false, "malformed PEM: " + e.getMessage()));
        }
        return List.copyOf(blocks);
    }

    private static DecodedBlock decodePem(int index, String label, byte[] content) {
        boolean acLabel = AC_LABEL.equals(label);
        if (!acLabel && !PKC_LABELS.contains(label)) {
            return new DecodedBlock(index, label, null, false, "not a certificate block");
        }
        Optional<Object> asLabeled = acLabel ? parseAttributeCertificate(content) : parsePublicKeyCertificate(content);
        return asLabeled
                .map(certificate -> new DecodedBlock(index, label, certificate, false, null))
                .or(() -> (acLabel ? parsePublicKeyCertificate(content) : parseAttributeCertificate(content))
                        .map(certificate -> relabeled(index, label, certificate)))
                .orElseGet(() -> new DecodedBlock(index, label, null, false, "content is not a valid " + label));
    }

    private static DecodedBlock relabeled(int index, String label, Object certificate) {
        String actual = certificate instanceof X509AttributeCertificateHolder ? AC_LABEL : "CERTIFICATE";
        log.warning("PEM block " + index + " is labelled " + label + " but contains a " + actual
                + "; reading it as a " + actual + ".");
        return new DecodedBlock(index, label, certificate, true, null);
    }

    private static Optional<Object> parseAttributeCertificate(byte[] der) {
        try {
            return Optional.of(new X509AttributeCertificateHolder(der));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    private static Optional<Object> parsePublicKeyCertificate(byte[] der) {
        try {
            return Optional.of(new X509CertificateHolder(der));
        } catch (Exception e) {
            return Optional.empty();
        }
    }
}
