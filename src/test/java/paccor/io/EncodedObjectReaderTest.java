package paccor.io;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import paccor.cert.CertKind;
import paccor.cert.PlatformCertificate;
import paccor.cli.RootCmd;
import paccor.cli.TestSupport;
import paccor.diagnostics.CertificateDiagnostics;

class EncodedObjectReaderTest extends TestSupport {
    private static final Path ATTRIBUTE_CERT = Path.of("src/test/resources/sample_testgen1/platform_cert.20250909102720.crt");
    private static final Path CA_CERT = Path.of("src/test/resources/sample_testgen1/PCTestCA.example.com.pem");
    private static final Path OTHER_CA_CERT = Path.of("src/test/resources/TestCA.cert.example.pem");
    private static final Path CA_KEY = Path.of("src/test/resources/sample_testgen1/private.pem");
    private static final Path RSA_KEY = Path.of("src/test/resources/ca.pkcs1.pem");

    @Test
    void bundleWithCaFirstSelectsTheAttributeCertificate() throws Exception {
        byte[] bundle = concat(CA_CERT, ATTRIBUTE_CERT);

        List<DecodedBlock> blocks = EncodedObjectReader.read(bundle);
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
        // Lookups return the first object of the requested type, not the first object in the file.
        Assertions.assertEquals(fromFile.getAttributeCertificate(), EncodedObjectReader.attributeCertificate(file).orElseThrow());
    }

    @Test
    void bundleWithKeyAndCertificatesDecodesEveryBlock() throws Exception {
        byte[] bundle = concat(CA_KEY, OTHER_CA_CERT, ATTRIBUTE_CERT);

        List<DecodedBlock> blocks = EncodedObjectReader.read(bundle);
        Assertions.assertEquals(3, blocks.size());
        Assertions.assertTrue(blocks.getFirst().as(PrivateKeyInfo.class).isPresent());
        Assertions.assertTrue(blocks.getFirst().describe().endsWith("private key"), blocks.getFirst().describe());
        Assertions.assertTrue(PlatformCertificate.load(bundle).isAttributeCertificate());

        File file = writeFile("bundle.pem", bundle);
        Assertions.assertTrue(EncodedObjectReader.privateKey(file).isPresent());
        Assertions.assertEquals(EncodedObjectReader.certificate(OTHER_CA_CERT.toFile()).orElseThrow(),
                EncodedObjectReader.certificate(file).orElseThrow());
    }

    @Test
    void attributeCertificateLabeledCertificateIsStillRead() throws Exception {
        String relabeled = Files.readString(ATTRIBUTE_CERT, StandardCharsets.US_ASCII)
                .replace("ATTRIBUTE CERTIFICATE", "CERTIFICATE");

        List<DecodedBlock> blocks = EncodedObjectReader.read(relabeled.getBytes(StandardCharsets.US_ASCII));
        Assertions.assertEquals(1, blocks.size());
        Assertions.assertTrue(blocks.getFirst().relabeled());
        Assertions.assertTrue(blocks.getFirst().attributeCertificate().isPresent());
        Assertions.assertTrue(blocks.getFirst().describe().contains("label does not match content"));

        PlatformCertificate certificate = PlatformCertificate.load(relabeled.getBytes(StandardCharsets.US_ASCII));
        Assertions.assertNotNull(certificate);
        Assertions.assertTrue(certificate.isAttributeCertificate());
        Assertions.assertNotNull(PlatformCertificate.fromAttributeCertificate(relabeled.getBytes(StandardCharsets.US_ASCII)));
        Assertions.assertTrue(EncodedObjectReader.attributeCertificate(
                writeFile("relabeled.pem", relabeled.getBytes(StandardCharsets.US_ASCII))).isPresent());
    }

    @Test
    void publicKeyCertificateLabeledAttributeCertificateIsStillRead() throws Exception {
        String relabeled = Files.readString(OTHER_CA_CERT, StandardCharsets.US_ASCII)
                .replace("BEGIN CERTIFICATE", "BEGIN ATTRIBUTE CERTIFICATE")
                .replace("END CERTIFICATE", "END ATTRIBUTE CERTIFICATE");

        DecodedBlock block = EncodedObjectReader.read(relabeled.getBytes(StandardCharsets.US_ASCII)).getFirst();
        Assertions.assertTrue(block.relabeled());
        Assertions.assertTrue(block.publicKeyCertificate().isPresent());
        Assertions.assertNull(PlatformCertificate.fromAttributeCertificate(relabeled.getBytes(StandardCharsets.US_ASCII)));
        Assertions.assertTrue(PlatformCertificate.load(relabeled.getBytes(StandardCharsets.US_ASCII)).isPublicKeyCertificate());
    }

    @Test
    void correctlyLabeledBlocksAreNotMarkedRelabeled() throws Exception {
        Assertions.assertFalse(EncodedObjectReader.read(Files.readAllBytes(ATTRIBUTE_CERT)).getFirst().relabeled());
        Assertions.assertFalse(EncodedObjectReader.read(Files.readAllBytes(CA_CERT)).getFirst().relabeled());
    }

    @Test
    void derInputIsOneBlockOfTheExpectedType() throws Exception {
        byte[] acDer = PlatformCertificate.load(ATTRIBUTE_CERT.toFile()).getAttributeCertificate().getEncoded();
        List<DecodedBlock> blocks = EncodedObjectReader.read(acDer);
        Assertions.assertEquals(1, blocks.size());
        Assertions.assertEquals(DecodedBlock.DER_LABEL, blocks.getFirst().label());
        Assertions.assertTrue(blocks.getFirst().attributeCertificate().isPresent());

        File pkcDer = writeFile("ca.der", EncodedObjectReader.certificate(CA_CERT.toFile()).orElseThrow().getEncoded());
        Assertions.assertTrue(EncodedObjectReader.certificate(pkcDer).isPresent());
        Assertions.assertTrue(EncodedObjectReader.attributeCertificate(pkcDer).isEmpty());
        Assertions.assertTrue(EncodedObjectReader.attributeCertificate(writeFile("ac.der", acDer)).isPresent());
    }

    @Test
    void mislabeledPemIsWarnedAboutOnceWhenLoaded() throws Throwable {
        File pkcDer = writeFile("ca.der", EncodedObjectReader.certificate(CA_CERT.toFile()).orElseThrow().getEncoded());
        byte[] relabeledPem = Files.readString(ATTRIBUTE_CERT, StandardCharsets.US_ASCII)
                .replace("ATTRIBUTE CERTIFICATE", "CERTIFICATE").getBytes(StandardCharsets.US_ASCII);
        File relabeledFile = writeFile("relabeled.pem", relabeledPem);

        List<LogRecord> derWarnings = warningsWhile(() -> {
            Assertions.assertTrue(EncodedObjectReader.attributeCertificate(pkcDer).isEmpty());
            Assertions.assertEquals(1, EncodedObjectReader.read(pkcDer).size());
        });
        List<LogRecord> readWarnings = warningsWhile(() -> EncodedObjectReader.read(relabeledPem));
        List<LogRecord> diagnosticWarnings = warningsWhile(() -> CertificateDiagnostics.inspect(relabeledPem));
        List<LogRecord> loadWarnings = warningsWhile(() -> PlatformCertificate.load(relabeledPem));
        List<LogRecord> viewWarnings = warningsWhile(() ->
                RootCmd.commandLine().execute("view", "-X", relabeledFile.toString(), "--diagnose"));

        Assertions.assertEquals(List.of(), derWarnings.stream().map(LogRecord::getMessage).toList());
        Assertions.assertEquals(List.of(), readWarnings.stream().map(LogRecord::getMessage).toList(), "the block reports it");
        Assertions.assertEquals(List.of(), diagnosticWarnings.stream().map(LogRecord::getMessage).toList(), "the diagnostics list it");
        Assertions.assertEquals(1, loadWarnings.size());
        Assertions.assertTrue(loadWarnings.getFirst().getMessage().contains("is labeled CERTIFICATE but contains an attribute certificate"),
                loadWarnings.getFirst().getMessage());
        Assertions.assertEquals(1, viewWarnings.size(), viewWarnings.stream().map(LogRecord::getMessage).toList().toString());
    }

    @Test
    void privateKeysAreReadFromPkcs8PkcsOneAndDer() throws Exception {
        PrivateKeyInfo pkcs8 = EncodedObjectReader.privateKey(CA_KEY.toFile()).orElseThrow();
        Assertions.assertTrue(EncodedObjectReader.privateKey(RSA_KEY.toFile()).isPresent());
        Assertions.assertEquals(pkcs8, EncodedObjectReader.privateKey(writeFile("key.der", pkcs8.getEncoded())).orElseThrow());
        Assertions.assertTrue(EncodedObjectReader.privateKey(CA_CERT.toFile()).isEmpty());
    }

    @Test
    void publicKeysAreReadFromPemAndDer() throws Exception {
        SubjectPublicKeyInfo key = EncodedObjectReader.certificate(CA_CERT.toFile()).orElseThrow().getSubjectPublicKeyInfo();
        File der = writeFile("key.der", key.getEncoded());
        File pem = writeFile("key.pem", PemType.PUBLIC_KEY.toPem(key.getEncoded()).getBytes(StandardCharsets.US_ASCII));

        Assertions.assertEquals(key, EncodedObjectReader.publicKey(der).orElseThrow());
        Assertions.assertEquals(key, EncodedObjectReader.publicKey(pem).orElseThrow());
        Assertions.assertTrue(EncodedObjectReader.publicKey(CA_CERT.toFile()).isEmpty());
    }

    @Test
    void certificatesAndCrlAreCollectedFromEveryReadableFile() throws Exception {
        X509CertificateHolder ca = EncodedObjectReader.certificate(CA_CERT.toFile()).orElseThrow();
        X509CRLHolder crl = new X509v2CRLBuilder(ca.getSubject(), new Date())
                .build(new JcaContentSignerBuilder("SHA256withRSA").build(new JcaPEMKeyConverter()
                        .getPrivateKey(EncodedObjectReader.privateKey(CA_KEY.toFile()).orElseThrow())));
        File crlPem = writeFile("ca.crl.pem", PemType.X509_CRL.toPem(crl.getEncoded()).getBytes(StandardCharsets.US_ASCII));
        File crlDer = writeFile("ca.crl", crl.getEncoded());
        File bundle = writeFile("bundle.pem", concat(OTHER_CA_CERT, CA_CERT));
        File missing = tempPath("missing.pem").toFile();

        Assertions.assertEquals(List.of(crl, crl), EncodedObjectReader.crls(List.of(crlPem, missing, crlDer)));
        Assertions.assertEquals(3, EncodedObjectReader.certificates(List.of(bundle, missing, CA_CERT.toFile())).size());
        Assertions.assertTrue(EncodedObjectReader.certificates(null).isEmpty());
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
        Assertions.assertTrue(EncodedObjectReader.read((byte[]) null).isEmpty());
        Assertions.assertTrue(EncodedObjectReader.read(new byte[0]).isEmpty());
        Assertions.assertTrue(EncodedObjectReader.read("no certificates here".getBytes(StandardCharsets.US_ASCII)).isEmpty());

        File missing = tempPath("missing.pem").toFile();
        Assertions.assertNull(PlatformCertificate.load(missing));
        Assertions.assertTrue(EncodedObjectReader.certificate(missing).isEmpty());
        DecodedBlock unreadable = EncodedObjectReader.read(missing).getFirst();
        Assertions.assertTrue(unreadable.problemDetail().orElseThrow().startsWith("could not read file"), unreadable.describe());
    }

    @Test
    void pemTypesRoundTrip() throws Exception {
        X509CertificateHolder ca = EncodedObjectReader.certificate(CA_CERT.toFile()).orElseThrow();
        String pem = PemType.CERTIFICATE.toPem(ca.getEncoded());

        Assertions.assertTrue(pem.startsWith("-----BEGIN CERTIFICATE-----"));
        Assertions.assertTrue(pem.endsWith("-----END CERTIFICATE-----"));
        Assertions.assertEquals(ca, EncodedObjectReader.read(pem.getBytes(StandardCharsets.US_ASCII)).getFirst()
                .publicKeyCertificate().orElseThrow());
        Assertions.assertEquals(PemType.ATTRIBUTE_CERTIFICATE, PemType.fromLabel("ATTRIBUTE CERTIFICATE").orElseThrow());
        Assertions.assertTrue(PemType.fromLabel("NOT A LABEL").isEmpty());
        Assertions.assertEquals(PemType.ATTRIBUTE_CERTIFICATE, CertKind.AC.pemType());
        Assertions.assertEquals(PemType.CERTIFICATE, CertKind.PKC.pemType());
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

    /**
     * The warnings EncodedObjectReader logs while the action runs.
     */
    /**
     * The warnings paccor logs while the action runs.
     */
    private static List<LogRecord> warningsWhile(Executable action) throws Throwable {
        Logger logger = Logger.getLogger("paccor");
        List<LogRecord> records = new ArrayList<>();
        Handler capture = new Handler() {
            @Override public void publish(LogRecord record) {
                Optional.of(record).filter(r -> r.getLevel().intValue() >= Level.WARNING.intValue()).ifPresent(records::add);
            }
            @Override public void flush() {}
            @Override public void close() {}
        };
        logger.addHandler(capture);
        try {
            action.execute();
        } finally {
            logger.removeHandler(capture);
        }
        return records;
    }
}
