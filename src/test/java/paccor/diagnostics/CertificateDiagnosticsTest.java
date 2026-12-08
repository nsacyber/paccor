package paccor.diagnostics;

import java.io.File;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Date;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.AttributeCertificateHolder;
import org.bouncycastle.cert.AttributeCertificateIssuer;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2AttributeCertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.cert.PlatformCertificate;
import paccor.cli.ClientExitCodes;
import paccor.cli.CommonOptions;
import paccor.cli.RootCmd;
import paccor.cli.TestSupport;
import paccor.io.EncodedObjectReader;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.validator.SpecificationValidationReport;
import paccor.validator.SpecificationValidator;

class CertificateDiagnosticsTest extends TestSupport {
    private static final Path ATTRIBUTE_CERT = Path.of("src/test/resources/sample_testgen1/platform_cert.20250909102720.crt");
    private static final String CA_CERT = "src/test/resources/sample_testgen1/PCTestCA.example.com.pem";
    private static final String CA_KEY = "src/test/resources/sample_testgen1/private.pem";
    private static final ASN1ObjectIdentifier UNKNOWN_ATTRIBUTE = new ASN1ObjectIdentifier("1.2.3.4.5.6");
    private static final long DAY = 24L * 60 * 60 * 1000;

    @Test
    void wellFormedCertificateDecodesAndReportsItsSpecificationMismatch() throws Exception {
        CertificateDiagnostics.DiagnosticReport report = CertificateDiagnostics.inspect(Files.readAllBytes(ATTRIBUTE_CERT));

        Assertions.assertTrue(report.certificate().isPresent());
        Assertions.assertEquals(1, report.blocks().size());
        Assertions.assertFalse(report.attributes().isEmpty());
        Assertions.assertTrue(report.attributes().stream()
                .filter(field -> field.oid().equals(TCGObjectIdentifier.tcgAtTcgCredentialSpecification))
                .allMatch(field -> field.status() == CertificateDiagnostics.Status.DECODED));
        Assertions.assertTrue(report.attributes().stream().noneMatch(field -> field.status() == CertificateDiagnostics.Status.FAILED),
                report.lines().toString());
        // The sample declares specification 1.1 but carries a platformConfiguration-v3 attribute.
        Assertions.assertFalse(report.specification().orElseThrow().ok());
        Assertions.assertTrue(report.platformTraits().orElseThrow().contains("tcgTrCatPlatformModel=Latitude 5510"));
        List<String> lines = report.lines();
        Assertions.assertTrue(lines.contains("Selected: AC, spec 2.0, type BASE"), lines.toString());
        Assertions.assertTrue(lines.contains("Specification: FAILED"), lines.toString());
        Assertions.assertTrue(lines.contains("  - Certificate encodes 2.0 semantics, but expected 1.1."), lines.toString());
    }

    @Test
    void malformedAndUnknownFieldsAreReportedNotThrown() throws Exception {
        byte[] certificate = malformedAttributeCertificate();

        CertificateDiagnostics.DiagnosticReport report = CertificateDiagnostics.inspect(certificate);

        Assertions.assertTrue(report.certificate().isPresent());
        CertificateDiagnostics.FieldDiagnostic spec = field(report.attributes(), TCGObjectIdentifier.tcgAtTcgCredentialSpecification);
        Assertions.assertEquals(CertificateDiagnostics.Status.FAILED, spec.status());
        Assertions.assertTrue(spec.line().startsWith("tcgAtTcgCredentialSpecification (2.23.133.2.23): FAILED"), spec.line());
        Assertions.assertEquals(CertificateDiagnostics.Status.NOT_INTERPRETED, field(report.attributes(), UNKNOWN_ATTRIBUTE).status());
        Assertions.assertEquals(CertificateDiagnostics.Status.DECODED,
                field(report.attributes(), TCGObjectIdentifier.tcgAtPlatformConfigurationV3).status());

        Assertions.assertTrue(report.subjectAlternativeNames().stream().anyMatch(name -> BCStyle.CN.equals(name.type())
                && name.status() == CertificateDiagnostics.Status.NOT_INTERPRETED));
        Assertions.assertTrue(report.subjectAlternativeNames().stream().anyMatch(name ->
                TCGObjectIdentifier.tcgAtPlatformManufacturerStr.equals(name.type())
                        && name.status() == CertificateDiagnostics.Status.DECODED));
        Assertions.assertTrue(report.platformTraits().orElseThrow().contains("tcgTrCatPlatformManufacturer=Acme"),
                report.platformTraits().orElseThrow());

        SpecificationValidationReport specification = report.specification().orElseThrow();
        Assertions.assertFalse(specification.ok());
        Assertions.assertTrue(specification.issues().stream().anyMatch(issue ->
                issue.startsWith("Certificate has a TCG credential specification attribute that could not be decoded")),
                specification.issues().toString());
        Assertions.assertEquals(specification, SpecificationValidator.validate(PlatformCertificate.load(certificate)));
    }

    @Test
    void unreadableInputStillProducesAReport() {
        CertificateDiagnostics.DiagnosticReport report = CertificateDiagnostics.inspect("not a certificate".getBytes(StandardCharsets.US_ASCII));

        Assertions.assertTrue(report.certificate().isEmpty());
        Assertions.assertTrue(report.lines().contains("Selected: none (no certificate could be read)"), report.lines().toString());
        Assertions.assertTrue(CertificateDiagnostics.inspect(null).certificate().isEmpty());
    }

    @Test
    void relabeledPemIsVisibleInTheBlocks() throws Exception {
        byte[] relabeled = Files.readString(ATTRIBUTE_CERT, StandardCharsets.US_ASCII)
                .replace("ATTRIBUTE CERTIFICATE", "CERTIFICATE").getBytes(StandardCharsets.US_ASCII);

        CertificateDiagnostics.DiagnosticReport report = CertificateDiagnostics.inspect(relabeled);

        Assertions.assertTrue(report.blocks().getFirst().relabeled());
        Assertions.assertTrue(report.lines().stream().anyMatch(line -> line.contains("label does not match content")));
    }

    @Test
    void viewDiagnosePrintsTheReportEvenWhenTheCertificateCannotBeRead() throws Exception {
        List<String> output = captureOutput(() -> Assertions.assertEquals(0,
                RootCmd.commandLine().execute("view", "-X", ATTRIBUTE_CERT.toString(), "--diagnose")));
        Assertions.assertTrue(output.contains("Diagnostics:"), output.toString());
        Assertions.assertTrue(output.stream().anyMatch(line -> line.contains("Specification: FAILED")), output.toString());

        Path garbage = tempPath("garbage.pem");
        Files.writeString(garbage, "not a certificate");
        output = captureOutput(() -> Assertions.assertEquals(ClientExitCodes.USAGE_ERROR.code(),
                RootCmd.commandLine().execute("view", "-X", garbage.toString(), "--diagnose")));
        Assertions.assertTrue(output.stream().anyMatch(line -> line.contains("Selected: none")), output.toString());

        output = captureOutput(() -> Assertions.assertEquals(0,
                RootCmd.commandLine().execute("view", "-X", ATTRIBUTE_CERT.toString())));
        Assertions.assertFalse(output.contains("Diagnostics:"), output.toString());
    }

    @Test
    void stringsOutsideTheSpecificationBoundsAreNotedButNotRejected() throws Exception {
        X509CertificateHolder ca = EncodedObjectReader.certificate(new File(CA_CERT)).orElseThrow();
        PrivateKeyInfo key = EncodedObjectReader.privateKey(new File(CA_KEY)).orElseThrow();
        Date now = new Date();
        X509v2AttributeCertificateBuilder builder = new X509v2AttributeCertificateBuilder(
                new AttributeCertificateHolder(ca), new AttributeCertificateIssuer(ca.getSubject()), BigInteger.TEN,
                new Date(now.getTime() - DAY), new Date(now.getTime() + DAY));
        builder.addAttribute(TCGObjectIdentifier.tcgAtTpmModel, new DERUTF8String(""));
        builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName(new X500Name(new RDN[] {
                new RDN(TCGObjectIdentifier.tcgAtPlatformManufacturerStr, new DERUTF8String("A".repeat(257))),
                new RDN(TCGObjectIdentifier.tcgAtPlatformModel, new DERUTF8String("M"))}))));
        byte[] certificate = builder.build(new JcaContentSignerBuilder("SHA256withRSA")
                .build(new JcaPEMKeyConverter().getPrivateKey(key))).getEncoded();

        CertificateDiagnostics.DiagnosticReport report = CertificateDiagnostics.inspect(certificate);

        Assertions.assertEquals(2, report.stringBounds().size(), report.stringBounds().toString());
        Assertions.assertTrue(report.stringBounds().stream().anyMatch(note -> note.contains("0 characters")));
        Assertions.assertTrue(report.stringBounds().stream().anyMatch(note -> note.contains("257 characters is outside 1..256")));
        Assertions.assertTrue(report.lines().contains("String bounds (informational):"), report.lines().toString());
        Assertions.assertTrue(CertificateDiagnostics.inspect(Files.readAllBytes(ATTRIBUTE_CERT)).stringBounds().isEmpty());
    }

    private static CertificateDiagnostics.FieldDiagnostic field(List<CertificateDiagnostics.FieldDiagnostic> fields, ASN1ObjectIdentifier oid) {
        return fields.stream().filter(field -> field.oid().equals(oid)).findFirst().orElseThrow();
    }

    /**
     * Attribute certificate whose TCG credential specification wraps TCGSpecificationVersion in an extra
     * SEQUENCE, with an unknown attribute and a SAN directoryName mixing a platform field with CN.
     */
    private static byte[] malformedAttributeCertificate() throws Exception {
        X509CertificateHolder ca = EncodedObjectReader.certificate(new File(CA_CERT)).orElseThrow();
        PrivateKeyInfo key = EncodedObjectReader.privateKey(new File(CA_KEY)).orElseThrow();
        Date now = new Date();
        X509v2AttributeCertificateBuilder builder = new X509v2AttributeCertificateBuilder(
                new AttributeCertificateHolder(ca), new AttributeCertificateIssuer(ca.getSubject()), BigInteger.TEN,
                new Date(now.getTime() - DAY), new Date(now.getTime() + DAY));
        builder.addAttribute(TCGObjectIdentifier.tcgAtTcgCredentialSpecification, new DERSequence(new DERSequence(
                new ASN1Encodable[] {new ASN1Integer(1), new ASN1Integer(1), new ASN1Integer(9)})));
        builder.addAttribute(TCGObjectIdentifier.tcgAtPlatformConfigurationV3, new DERSequence());
        builder.addAttribute(UNKNOWN_ATTRIBUTE, new DERUTF8String("vendor data"));
        builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName(new X500Name(new RDN[] {
                new RDN(BCStyle.CN, new DERUTF8String("platform")),
                new RDN(TCGObjectIdentifier.tcgAtPlatformManufacturerStr, new DERUTF8String("Acme"))}))));
        return builder.build(new JcaContentSignerBuilder("SHA256withRSA")
                .build(new JcaPEMKeyConverter().getPrivateKey(key))).getEncoded();
    }

    private static List<String> captureOutput(Runnable action) {
        List<String> messages = new CopyOnWriteArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord logRecord) {
                messages.add(logRecord.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        Logger logger = Logger.getLogger(CommonOptions.class.getName());
        logger.addHandler(handler);
        try {
            action.run();
        } finally {
            logger.removeHandler(handler);
        }
        return messages;
    }
}
