package paccor.cert;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.cli.TestSupport;

class CertificateBlockReaderTest extends TestSupport {
    private static final Path ATTRIBUTE_CERT = Path.of("src/test/resources/sample_testgen1/platform_cert.20250909102720.crt");
    private static final Path CA_CERT = Path.of("src/test/resources/sample_testgen1/PCTestCA.example.com.pem");
    private static final Path OTHER_CA_CERT = Path.of("src/test/resources/TestCA.cert.example.pem");
    private static final Path CA_KEY = Path.of("src/test/resources/sample_testgen1/private.pem");

    @Test
    void bundleWithCaFirstSelectsTheAttributeCertificate() throws Exception {
        byte[] bundle = concat(CA_CERT, ATTRIBUTE_CERT);

        List<CertificateBlockReader.DecodedBlock> blocks = CertificateBlockReader.read(bundle);
        Assertions.assertEquals(2, blocks.size());
        Assertions.assertTrue(blocks.get(0).publicKeyCertificate().isPresent());
        Assertions.assertTrue(blocks.get(1).attributeCertificate().isPresent());

        PlatformCertificate fromBytes = PlatformCertificate.load(bundle);
        Assertions.assertNotNull(fromBytes);
        Assertions.assertTrue(fromBytes.isAttributeCertificate());

        File file = writeFile("bundle.pem", bundle);
        PlatformCertificate fromFile = PlatformCertificate.load(file);
        Assertions.assertNotNull(fromFile);
        Assertions.assertTrue(fromFile.isAttributeCertificate());
        Assertions.assertEquals(file, fromFile.getFile());
        Assertions.assertArrayEquals(fromBytes.getAttributeCertificate().getEncoded(),
                fromFile.getAttributeCertificate().getEncoded());
    }

    @Test
    void bundleWithKeyAndCertificatesIgnoresTheKey() throws Exception {
        byte[] bundle = concat(CA_KEY, OTHER_CA_CERT, ATTRIBUTE_CERT);

        List<CertificateBlockReader.DecodedBlock> blocks = CertificateBlockReader.read(bundle);
        Assertions.assertEquals(3, blocks.size());
        Assertions.assertTrue(blocks.get(0).problemDetail().isPresent());
        Assertions.assertTrue(PlatformCertificate.load(bundle).isAttributeCertificate());
    }

    @Test
    void attributeCertificateLabelledCertificateIsStillRead() throws Exception {
        String relabeled = Files.readString(ATTRIBUTE_CERT, StandardCharsets.US_ASCII)
                .replace("ATTRIBUTE CERTIFICATE", "CERTIFICATE");

        List<CertificateBlockReader.DecodedBlock> blocks = CertificateBlockReader.read(relabeled.getBytes(StandardCharsets.US_ASCII));
        Assertions.assertEquals(1, blocks.size());
        Assertions.assertTrue(blocks.getFirst().relabeled());
        Assertions.assertTrue(blocks.getFirst().attributeCertificate().isPresent());
        Assertions.assertTrue(blocks.getFirst().describe().contains("label does not match content"));

        PlatformCertificate certificate = PlatformCertificate.load(relabeled.getBytes(StandardCharsets.US_ASCII));
        Assertions.assertNotNull(certificate);
        Assertions.assertTrue(certificate.isAttributeCertificate());
        Assertions.assertNotNull(PlatformCertificate.fromAttributeCertificate(relabeled.getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void publicKeyCertificateLabelledAttributeCertificateIsStillRead() throws Exception {
        String relabeled = Files.readString(OTHER_CA_CERT, StandardCharsets.US_ASCII)
                .replace("BEGIN CERTIFICATE", "BEGIN ATTRIBUTE CERTIFICATE")
                .replace("END CERTIFICATE", "END ATTRIBUTE CERTIFICATE");

        CertificateBlockReader.DecodedBlock block = CertificateBlockReader.read(relabeled.getBytes(StandardCharsets.US_ASCII)).getFirst();
        Assertions.assertTrue(block.relabeled());
        Assertions.assertTrue(block.publicKeyCertificate().isPresent());
        Assertions.assertNull(PlatformCertificate.fromAttributeCertificate(relabeled.getBytes(StandardCharsets.US_ASCII)));
        Assertions.assertTrue(PlatformCertificate.load(relabeled.getBytes(StandardCharsets.US_ASCII)).isPublicKeyCertificate());
    }

    @Test
    void correctlyLabelledBlocksAreNotMarkedRelabeled() throws Exception {
        Assertions.assertFalse(CertificateBlockReader.read(Files.readAllBytes(ATTRIBUTE_CERT)).getFirst().relabeled());
        Assertions.assertFalse(CertificateBlockReader.read(Files.readAllBytes(CA_CERT)).getFirst().relabeled());
    }

    @Test
    void derInputIsOneBlock() throws Exception {
        byte[] der = PlatformCertificate.load(ATTRIBUTE_CERT.toFile()).getAttributeCertificate().getEncoded();

        List<CertificateBlockReader.DecodedBlock> blocks = CertificateBlockReader.read(der);
        Assertions.assertEquals(1, blocks.size());
        Assertions.assertEquals(CertificateBlockReader.DER_LABEL, blocks.getFirst().label());
        Assertions.assertTrue(blocks.getFirst().attributeCertificate().isPresent());
    }

    @Test
    void certificateWithoutPlatformContentIsStillLoadedWhenItIsTheOnlyOne() throws Exception {
        PlatformCertificate certificate = PlatformCertificate.load(concat(OTHER_CA_CERT, CA_CERT));

        Assertions.assertNotNull(certificate);
        Assertions.assertTrue(certificate.isPublicKeyCertificate());
        // Neither CA certificate carries platform content, so the first one is kept, as before.
        Assertions.assertFalse(PlatformCertificate.carriesPlatformContent(certificate.getPublicKeyCertificate()));
        Assertions.assertEquals(PlatformCertificate.load(OTHER_CA_CERT.toFile()).serialNumber(), certificate.serialNumber());
    }

    @Test
    void emptyAndUnreadableInputYieldNothing() throws Exception {
        Assertions.assertTrue(CertificateBlockReader.read(null).isEmpty());
        Assertions.assertTrue(CertificateBlockReader.read(new byte[0]).isEmpty());
        Assertions.assertTrue(CertificateBlockReader.read("no certificates here".getBytes(StandardCharsets.US_ASCII)).isEmpty());
        Assertions.assertNull(PlatformCertificate.load(tempPath("missing.pem").toFile()));
    }

    private static byte[] concat(Path... files) throws Exception {
        StringBuilder text = new StringBuilder();
        for (Path file : files) {
            text.append(Files.readString(file, StandardCharsets.US_ASCII)).append(System.lineSeparator());
        }
        return text.toString().getBytes(StandardCharsets.US_ASCII);
    }

    private File writeFile(String name, byte[] bytes) throws Exception {
        Path path = tempPath(name);
        Files.write(path, bytes);
        return path.toFile();
    }
}
