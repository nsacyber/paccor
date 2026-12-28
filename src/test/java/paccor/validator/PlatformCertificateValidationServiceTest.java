package paccor.validator;

import java.io.File;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.function.Function;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import paccor.cert.PlatformCertificate;
import paccor.cli.ClientExitCodes;
import paccor.cli.RootCmd;
import paccor.cli.TestSupport;
import paccor.crypto.AlgorithmPolicy;
import paccor.crypto.AlgorithmPreferences;
import paccor.crypto.CertificateValidity;
import paccor.json.HardwareManifestJsonHelper;
import paccor.io.EncodedObjectReader;

class PlatformCertificateValidationServiceTest extends TestSupport {
    private static final String CA_CERT = "src/test/resources/sample_testgen1/PCTestCA.example.com.pem";
    private static final String CA_KEY = "src/test/resources/sample_testgen1/private.pem";
    private static final String EK_CERT = "src/test/resources/sample_testgen1/ek.crt";
    private static final String ATTRIBUTES = "src/test/resources/sample_testgen1/localhost-policyreference-v2.json";
    private static final String EXTENSIONS = "src/test/resources/tutorials/base-bare-bones-extentions-no-ti.json";
    private static final File COMPONENTS = new File("src/test/resources/tutorials/v2/components.json");
    private static final File DELTA_COMPONENTS = new File("src/test/resources/tutorials/v2/deltacomponents1.json");
    private static final File AFTER_DELTA = new File("src/test/resources/tutorials/v2/rebasecomponents1.json");
    private static final Instant NOW = Instant.parse("2027-01-15T00:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static X509CertificateHolder issuer;
    private static PrivateKeyInfo issuerKey;

    @BeforeAll
    static void loadIssuer() {
        issuer = EncodedObjectReader.certificate(new File(CA_CERT)).orElseThrow();
        issuerKey = EncodedObjectReader.privateKey(new File(CA_KEY)).orElseThrow();
    }

    @Test
    void singleSettingEnforcesCurrentAcAndPkcWithoutTrustOrCrlInputs() throws Exception {
        for (String kind : List.of("ac", "pkc")) {
            for (String[] window : List.of(
                    new String[] {"20240101", "20260101", "EXPIRED"},
                    new String[] {"20280101", "20300101", "NOT_YET_VALID"},
                    new String[] {"20240101", "20300101", "OK"})) {
                PlatformCertificate certificate = PlatformCertificate.load(issue(kind + window[2], kind,
                        window[0], window[1], COMPONENTS, null).toFile());
                Assertions.assertNotNull(certificate);
                PlatformCertificateValidationService.Result informational = service(false).validateDetailed(certificate);
                PlatformCertificateValidationService.Result enforced = service(true).validateDetailed(certificate);
                Assertions.assertEquals(CertificateValidity.valueOf(window[2]), informational.platformValidity());
                Assertions.assertEquals(informational.platformValidity(), enforced.platformValidity());
                Assertions.assertEquals(NOW, enforced.evaluationTime());
                Assertions.assertEquals(CertificateValidity.OK, enforced.signerValidity().orElseThrow());
                Assertions.assertTrue(informational.report().ok());
                Assertions.assertTrue(enforced.report().signatureOk());
                Assertions.assertTrue(enforced.report().specificationOk());
                Assertions.assertTrue(enforced.report().componentsOk());
                Assertions.assertEquals(window[2].equals("OK"), enforced.report().validityOk());
                Assertions.assertEquals(window[2].equals("OK"), enforced.report().ok());
                Assertions.assertFalse(enforced.trustChecked());
                Assertions.assertFalse(enforced.crlChecked());
                Assertions.assertEquals(enforced.report(), service(true).validate(certificate));
                Assertions.assertEquals(enforced.report().ok() ? 0 : ClientExitCodes.VALIDATION_FAILED.code(),
                        cliValidate(certificate.getFile(), true));
                Assertions.assertEquals(0, cliValidate(certificate.getFile(), false));
            }
        }
    }

    @Test
    void signerWindowIsEnforcedWithoutTrustPath() throws Exception {
        PlatformCertificate certificate = PlatformCertificate.load(issue("base", "ac", "20240101", "20300101",
                COMPONENTS, null).toFile());
        for (Instant end : List.of(NOW.minusSeconds(60), NOW.plusSeconds(120))) {
            Instant start = end.minusSeconds(60);
            X509CertificateHolder signer = issuerWithWindow(start, end);
            PlatformCertificateValidationService.Result result = PlatformCertificateValidationService.builder()
                    .issuerCertificate(signer).componentsJson(COMPONENTS).validityPolicy(ValidityPolicy.ENFORCED).clock(CLOCK)
                    .build().validateDetailed(certificate);
            Assertions.assertTrue(result.report().signatureOk());
            Assertions.assertFalse(result.report().validityOk());
            Assertions.assertFalse(result.report().ok());
            Assertions.assertEquals(end.isBefore(NOW) ? CertificateValidity.EXPIRED : CertificateValidity.NOT_YET_VALID,
                    result.signerValidity().orElseThrow());
            Assertions.assertTrue(PlatformCertificateValidationService.builder().issuerCertificate(signer)
                    .componentsJson(COMPONENTS).clock(CLOCK).build().validate(certificate).ok());
        }
    }

    @Test
    void previousCertificatesAreEnforcedOnlyWhenMaterialized() throws Exception {
        Path expiredBase = issue("expired-base", "ac", "20240101", "20260101", COMPONENTS, null);
        Path validBase = issue("valid-base", "ac", "20240101", "20300101", COMPONENTS, null);
        PlatformCertificate delta = PlatformCertificate.load(issue("delta", "ac", "20240101", "20300101",
                DELTA_COMPONENTS, expiredBase).toFile());
        PlatformCertificate validDelta = PlatformCertificate.load(issue("valid-delta", "ac", "20240101", "20300101",
                DELTA_COMPONENTS, validBase).toFile());
        List<File> previous = List.of(expiredBase.toFile(), validBase.toFile());
        Assertions.assertTrue(PlatformCertificateValidationService.builder().issuerCertificate(issuer)
                .previousPlatformCertificates(previous).componentsJson(AFTER_DELTA).clock(CLOCK)
                .build().validate(delta).ok());
        ValidationReport enforced = PlatformCertificateValidationService.builder().issuerCertificate(issuer)
                .previousPlatformCertificates(previous).componentsJson(AFTER_DELTA).clock(CLOCK).validityPolicy(ValidityPolicy.ENFORCED)
                .build().validate(delta);
        Assertions.assertFalse(enforced.componentsOk());
        Assertions.assertFalse(enforced.ok());
        Assertions.assertTrue(PlatformCertificateValidationService.builder().issuerCertificate(issuer)
                .previousPlatformCertificates(previous).componentsJson(AFTER_DELTA).clock(CLOCK).validityPolicy(ValidityPolicy.ENFORCED)
                .build().validate(validDelta).ok());
        Assertions.assertTrue(PlatformCertificateValidationService.builder().issuerCertificate(issuer)
                .previousPlatformCertificates(previous).skipComponentValidation(true).clock(CLOCK).validityPolicy(ValidityPolicy.ENFORCED)
                .build().validate(delta).ok());
        // A same-key signer with an expired window still verifies cryptographically, but
        // must be rejected for previous certificates too, not just the current certificate.
        X509CertificateHolder expiredSigner = issuerWithWindow(NOW.minusSeconds(120), NOW.minusSeconds(60));
        ValidationReport expiredIssuerReport = PlatformCertificateValidationService.builder()
                .issuerCertificate(expiredSigner).previousPlatformCertificates(previous).componentsJson(AFTER_DELTA)
                .clock(CLOCK).validityPolicy(ValidityPolicy.ENFORCED).build().validate(validDelta);
        Assertions.assertTrue(expiredIssuerReport.signatureOk());
        Assertions.assertFalse(expiredIssuerReport.validityOk());
        Assertions.assertFalse(expiredIssuerReport.componentsOk());
    }

    @Test
    void trustAndCrlTimeChecksRemainIndependentOfValidityEnforcement() throws Exception {
        PlatformCertificate certificate = PlatformCertificate.load(issue("base", "ac", "20240101", "20300101",
                COMPONENTS, null).toFile());
        X509CRLHolder usable = crl(NOW.minusSeconds(60), NOW.plusSeconds(60));
        X509CRLHolder expired = crl(NOW.minusSeconds(240), NOW.minusSeconds(180));
        for (Instant at : List.of(NOW, NOW.plusSeconds(61), NOW.minusSeconds(61))) {
            PlatformCertificateValidationService.Result result = PlatformCertificateValidationService.builder()
                    .issuerCertificate(issuer).trustAnchors(List.of(issuer)).crls(List.of(expired, usable))
                    .componentsJson(COMPONENTS).clock(Clock.fixed(at, ZoneOffset.UTC))
                    .build().validateDetailed(certificate);
            Assertions.assertTrue(result.trustChecked());
            Assertions.assertTrue(result.crlChecked());
            Assertions.assertTrue(result.report().trustOk());
            Assertions.assertEquals(at.equals(NOW), result.report().crlOk());
            Assertions.assertEquals(at.equals(NOW), result.report().ok());
        }
        X509CertificateHolder expiredAnchor = issuerWithWindow(NOW.minusSeconds(120), NOW.minusSeconds(60));
        ValidationReport report = PlatformCertificateValidationService.builder().issuerCertificate(expiredAnchor)
                .trustAnchors(List.of(expiredAnchor)).componentsJson(COMPONENTS).clock(CLOCK)
                .build().validate(certificate);
        Assertions.assertTrue(report.signatureOk());
        Assertions.assertTrue(report.validityOk());
        Assertions.assertFalse(report.trustOk());
        Assertions.assertFalse(report.ok());
    }

    @Test
    void missingPreviousCertificateIsNamedByIssuerAndSerial() throws Exception {
        Path base = issue("base", "ac", "20240101", "20300101", COMPONENTS, null);
        PlatformCertificate delta = PlatformCertificate.load(issue("delta", "ac", "20240101", "20300101",
                DELTA_COMPONENTS, base).toFile());

        List<String> issues = PlatformCertificateValidationService.builder().issuerCertificate(issuer)
                .previousPlatformCertificates(List.of(new File("src/test/resources/sample_testgen1/platform_cert.20250909102720.crt")))
                .componentsJson(AFTER_DELTA).clock(CLOCK).build().validateDetailed(delta).issues();

        String missing = issues.stream().filter(issue -> issue.startsWith("Missing previous platform certificate: "))
                .findFirst().orElseThrow(() -> new AssertionError(issues.toString()));
        Assertions.assertTrue(missing.contains("issuer " + issuer.getSubject() + ", serial 01"), missing);
    }

    /**
     * Test that an imposter certificate with the base's issuer and serial number but a different signature
     * does not trick the validate command on a delta certificate.
     */
    @Test
    void deltaWithImpostorBaseFails() throws Exception {
        Path base = issue("base", "ac", "20240101", "20300101", COMPONENTS, null);
        Path impostor = issue("impostor", "ac", "20240101", "20310101", COMPONENTS, null);
        PlatformCertificate baseCertificate = PlatformCertificate.load(base.toFile());
        PlatformCertificate impostorCertificate = PlatformCertificate.load(impostor.toFile());
        PlatformCertificate delta = PlatformCertificate.load(issue("delta", "ac", "20240101", "20300101",
                DELTA_COMPONENTS, base).toFile());
        Assertions.assertEquals(baseCertificate.serialNumber(), impostorCertificate.serialNumber());

        PlatformCertificateValidationService.Result result = PlatformCertificateValidationService.builder()
                .issuerCertificate(issuer).previousCertificates(List.of(impostorCertificate))
                .componentsJson(AFTER_DELTA).clock(CLOCK).build().validateDetailed(delta);
        Assertions.assertFalse(result.report().ok());
        Assertions.assertFalse(result.report().componentsOk());
        Assertions.assertTrue(result.issues().stream()
                .anyMatch(issue -> issue.startsWith("Missing previous platform certificate: ")), result.issues().toString());
        Assertions.assertTrue(PlatformCertificateValidationService.builder()
                .issuerCertificate(issuer).previousCertificates(List.of(baseCertificate))
                .componentsJson(AFTER_DELTA).clock(CLOCK).build().validate(delta).ok());
    }

    /**
     * Test that a delta only builds on the certificate its previous platform certificates identify.
     */
    @Test
    void deltaBuildsOnTheCertificateItIdentifies() throws Exception {
        Path base = issue("base", "ac", "20240101", "20300101", COMPONENTS, null);
        PlatformCertificate baseCertificate = PlatformCertificate.load(base.toFile());
        PlatformCertificate impostor = PlatformCertificate.load(issue("impostor", "ac", "20240101", "20310101",
                COMPONENTS, null).toFile());
        PlatformCertificate delta = PlatformCertificate.load(issue("delta", "ac", "20240101", "20300101",
                DELTA_COMPONENTS, base).toFile());

        Assertions.assertTrue(delta.buildsOn(baseCertificate));
        Assertions.assertFalse(delta.buildsOn(impostor));
        Assertions.assertFalse(baseCertificate.buildsOn(delta));
        Assertions.assertFalse(delta.buildsOn(null));
    }

    @Test
    void capturesOneInstantPerCallEvenWithAnAdvancingClock() throws Exception {
        Path base = issue("base", "ac", "20240101", "20300101", COMPONENTS, null);
        PlatformCertificate delta = PlatformCertificate.load(issue("delta", "ac", "20240101", "20300101",
                DELTA_COMPONENTS, base).toFile());
        Clock clock = Mockito.mock(Clock.class);
        Mockito.when(clock.instant()).thenReturn(NOW, Instant.parse("2040-01-01T00:00:00Z"));
        PlatformCertificateValidationService service = PlatformCertificateValidationService.builder()
                .issuerCertificate(issuer).trustAnchors(List.of(issuer)).crls(List.of(crl(NOW, NOW.plusSeconds(60))))
                .previousPlatformCertificates(List.of(base.toFile())).componentsJson(AFTER_DELTA)
                .validityPolicy(ValidityPolicy.ENFORCED).clock(clock).build();
        Assertions.assertTrue(service.validate(delta).ok());
        Mockito.verify(clock, Mockito.times(1)).instant();
        PlatformCertificateValidationService.Result second = service.validateDetailed(delta);
        Assertions.assertFalse(second.report().ok());
        Assertions.assertEquals(Instant.parse("2040-01-01T00:00:00Z"), second.evaluationTime());
        Mockito.verify(clock, Mockito.times(2)).instant();
    }

    @Test
    void missingInputsAreFailuresUnlessChecksAreOptionalOrExplicitlySkipped() throws Exception {
        PlatformCertificate certificate = PlatformCertificate.load(issue("base", "ac", "20240101", "20300101",
                COMPONENTS, null).toFile());
        PlatformCertificateValidationService.Result missing = PlatformCertificateValidationService.builder()
                .clock(CLOCK).build().validateDetailed(certificate);
        Assertions.assertFalse(missing.report().signatureOk());
        Assertions.assertFalse(missing.report().componentsOk());
        Assertions.assertTrue(missing.signerValidity().isEmpty());
        Assertions.assertFalse(missing.report().ok());
        Assertions.assertTrue(service(true).validate(certificate).ok());
        ValidationReport wrongSigner = PlatformCertificateValidationService.builder()
                .issuerCertificate(EncodedObjectReader.certificate(new File("src/test/resources/TestCA.cert.example.pem")).orElseThrow())
                .componentsJson(COMPONENTS).clock(CLOCK).build().validate(certificate);
        Assertions.assertFalse(wrongSigner.signatureOk());
        Assertions.assertTrue(wrongSigner.componentsOk());
        Assertions.assertFalse(wrongSigner.ok());
        ValidationReport mismatch = PlatformCertificateValidationService.builder().issuerCertificate(issuer)
                .componentsJson(AFTER_DELTA).clock(CLOCK).build().validate(certificate);
        Assertions.assertTrue(mismatch.signatureOk());
        Assertions.assertFalse(mismatch.componentsOk());
        Assertions.assertFalse(mismatch.ok());
        ValidationReport skipped = PlatformCertificateValidationService.builder().issuerCertificate(issuer)
                .skipComponentValidation(true).clock(CLOCK).build().validate(certificate);
        Assertions.assertTrue(skipped.ok());
        PlatformCertificateValidationService.Result requested = PlatformCertificateValidationService.builder()
                .issuerCertificate(issuer).skipComponentValidation(true).checkTrust(true).checkRevocation(true)
                .clock(CLOCK).build().validateDetailed(certificate);
        Assertions.assertTrue(requested.trustChecked());
        Assertions.assertTrue(requested.crlChecked());
        Assertions.assertFalse(requested.report().trustOk());
        Assertions.assertFalse(requested.report().crlOk());
        Assertions.assertFalse(requested.report().ok());
        Assertions.assertThrows(IllegalArgumentException.class, () -> PlatformCertificateValidationService.builder()
                .componentsJson(COMPONENTS).skipComponentValidation(true).build());
        Assertions.assertThrows(NullPointerException.class, () -> service(true).validate(null));
    }

    @Test
    void suppliedListsAreSnapshotAndSpecificationFailuresAreRetained() throws Exception {
        PlatformCertificate certificate = PlatformCertificate.load(issue("base", "ac", "20240101", "20300101",
                COMPONENTS, null).toFile());
        List<X509CertificateHolder> anchors = new ArrayList<>(List.of(issuer));
        List<X509CRLHolder> crlList = new ArrayList<>(List.of(crl(NOW, NOW.plusSeconds(60))));
        PlatformCertificateValidationService service = PlatformCertificateValidationService.builder()
                .issuerCertificate(issuer).componentsJson(COMPONENTS).trustAnchors(anchors).crls(crlList).clock(CLOCK).build();
        anchors.clear();
        crlList.clear();
        Assertions.assertTrue(service.validate(certificate).ok());
        PlatformCertificateValidationService.Result invalidProfile = PlatformCertificateValidationService.builder()
                .issuerCertificate(issuer).skipComponentValidation(true).clock(CLOCK).build()
                .validateDetailed(PlatformCertificate.fromPublicKeyCertificate(issuer.getEncoded()));
        Assertions.assertFalse(invalidProfile.specification().ok());
        Assertions.assertFalse(invalidProfile.specification().issues().isEmpty());
        Assertions.assertFalse(invalidProfile.report().specificationOk());
        Assertions.assertFalse(invalidProfile.report().ok());
    }

    @Test
    void omittedClockUsesCurrentSystemTime() throws Exception {
        PlatformCertificate certificate = PlatformCertificate.load(issue("base", "ac", "20240101", "20300101",
                COMPONENTS, null).toFile());
        Instant before = Clock.systemUTC().instant();
        PlatformCertificateValidationService.Result result = PlatformCertificateValidationService.builder()
                .issuerCertificate(issuer).componentsJson(COMPONENTS).build().validateDetailed(certificate);
        Instant after = Clock.systemUTC().instant();
        Assertions.assertFalse(result.evaluationTime().isBefore(before));
        Assertions.assertFalse(result.evaluationTime().isAfter(after));
        Assertions.assertTrue(result.report().validityOk());
    }

    @Test
    void inMemoryManifestAndPreviousCertificatesMatchFileInputs() throws Exception {
        Path base = issue("base", "ac", "20240101", "20300101", COMPONENTS, null);
        PlatformCertificate delta = PlatformCertificate.load(issue("delta", "ac", "20240101", "20300101",
                DELTA_COMPONENTS, base).toFile());
        HardwareManifestJsonHelper manifest = HardwareManifestJsonHelper.fromJson(Files.readString(AFTER_DELTA.toPath()));
        Assertions.assertNotNull(manifest);

        PlatformCertificateValidationService.Result inMemory = PlatformCertificateValidationService.builder()
                .issuerCertificate(issuer)
                .previousCertificates(List.of(PlatformCertificate.load(Files.readAllBytes(base))))
                .componentsManifest(manifest).clock(CLOCK).validityPolicy(ValidityPolicy.ENFORCED)
                .build().validateDetailed(delta);
        PlatformCertificateValidationService.Result fromFiles = PlatformCertificateValidationService.builder()
                .issuerCertificate(issuer).previousPlatformCertificates(List.of(base.toFile()))
                .componentsJson(AFTER_DELTA).clock(CLOCK).validityPolicy(ValidityPolicy.ENFORCED)
                .build().validateDetailed(delta);

        Assertions.assertTrue(inMemory.report().ok(), inMemory.issues().toString());
        Assertions.assertEquals(fromFiles.report(), inMemory.report());
        Assertions.assertTrue(inMemory.issues().isEmpty(), inMemory.issues().toString());
        ComponentValidationResult components = inMemory.components().orElseThrow();
        Assertions.assertTrue(components.ok());
        Assertions.assertTrue(components.platformIdentifiersOk());
        Assertions.assertEquals(manifest.platformTraits() != null, components.platformIdentifiersChecked());
        Assertions.assertTrue(components.materialized().isPresent());
        Assertions.assertTrue(components.comparison().orElseThrow().ok());

        PlatformCertificateValidationService.Result withoutPrevious = PlatformCertificateValidationService.builder()
                .issuerCertificate(issuer).componentsManifest(manifest).clock(CLOCK)
                .build().validateDetailed(delta);
        Assertions.assertFalse(withoutPrevious.report().componentsOk());
        Assertions.assertTrue(withoutPrevious.issues().stream().anyMatch(issue -> issue.contains("requires previous platform certificates")),
                withoutPrevious.issues().toString());
    }

    @Test
    void issuerCandidatesResolveTheSignerOfCurrentAndPreviousCertificates() throws Exception {
        X509CertificateHolder unrelated = EncodedObjectReader.certificate(new File("src/test/resources/TestCA.cert.example.pem")).orElseThrow();
        Path base = issue("base", "ac", "20240101", "20300101", COMPONENTS, null);
        PlatformCertificate baseCertificate = PlatformCertificate.load(base.toFile());
        PlatformCertificate delta = PlatformCertificate.load(issue("delta", "ac", "20240101", "20300101",
                DELTA_COMPONENTS, base).toFile());

        PlatformCertificateValidationService.Result result = PlatformCertificateValidationService.builder()
                .issuerCandidates(List.of(unrelated, issuer)).componentsJson(COMPONENTS).clock(CLOCK)
                .build().validateDetailed(baseCertificate);
        Assertions.assertTrue(result.report().ok(), result.issues().toString());
        Assertions.assertEquals(issuer, result.signer().orElseThrow());
        Assertions.assertEquals(CertificateValidity.OK, result.signerValidity().orElseThrow());

        // The wrong explicit issuer falls back to the candidates.
        Assertions.assertTrue(PlatformCertificateValidationService.builder()
                .issuerCertificate(unrelated).issuerCandidates(List.of(issuer))
                .previousCertificates(List.of(baseCertificate)).componentsJson(AFTER_DELTA).clock(CLOCK)
                .build().validate(delta).ok());

        PlatformCertificateValidationService.Result unsigned = PlatformCertificateValidationService.builder()
                .issuerCandidates(List.of(unrelated)).skipComponentValidation(true).clock(CLOCK)
                .build().validateDetailed(baseCertificate);
        Assertions.assertFalse(unsigned.report().signatureOk());
        Assertions.assertTrue(unsigned.signer().isEmpty());
        Assertions.assertTrue(unsigned.issues().contains("The certificate signature did not verify with any supplied issuer certificate."));

        Assertions.assertTrue(PlatformCertificateValidationService.builder().skipComponentValidation(true).clock(CLOCK)
                .build().validateDetailed(baseCertificate).issues().contains("No issuer certificate was supplied."));
    }

    @Test
    void failureReasonsAreReturnedWithTheReport() throws Exception {
        PlatformCertificate certificate = PlatformCertificate.load(issue("base", "ac", "20240101", "20300101",
                COMPONENTS, null).toFile());

        PlatformCertificateValidationService.Result mismatch = PlatformCertificateValidationService.builder()
                .issuerCertificate(issuer).componentsJson(AFTER_DELTA).clock(CLOCK).build().validateDetailed(certificate);
        Assertions.assertFalse(mismatch.report().componentsOk());
        ComponentValidationReport comparison = mismatch.components().orElseThrow().comparison().orElseThrow();
        Assertions.assertFalse(comparison.ok());
        Assertions.assertFalse(comparison.match().complete());
        Assertions.assertTrue(mismatch.issues().containsAll(comparison.issues()));

        X509CertificateHolder expiredAnchor = issuerWithWindow(NOW.minusSeconds(120), NOW.minusSeconds(60));
        PlatformCertificateValidationService.Result expiredTrust = PlatformCertificateValidationService.builder()
                .issuerCertificate(expiredAnchor).trustAnchors(List.of(expiredAnchor)).skipComponentValidation(true)
                .clock(CLOCK).build().validateDetailed(certificate);
        Assertions.assertFalse(expiredTrust.report().trustOk());
        Assertions.assertTrue(expiredTrust.trust().orElseThrow().issues().getFirst().contains("EXPIRED"),
                expiredTrust.issues().toString());
        Assertions.assertTrue(expiredTrust.issues().containsAll(expiredTrust.trust().orElseThrow().issues()));

        Assertions.assertTrue(PlatformCertificateValidationService.builder()
                .issuerCertificate(expiredAnchor).trustAnchors(List.of(expiredAnchor)).skipComponentValidation(true)
                .validityPolicy(ValidityPolicy.IGNORED).clock(CLOCK).build().validate(certificate).trustOk());
    }

    @Test
    void ignoredValidityPolicyAcceptsExpiredCertificatesThroughTheWholeChain() throws Exception {
        Path expiredBase = issue("expired-base", "ac", "20240101", "20260101", COMPONENTS, null);
        PlatformCertificate expiredDelta = PlatformCertificate.load(issue("expired-delta", "ac", "20240101", "20260101",
                DELTA_COMPONENTS, expiredBase).toFile());
        X509CertificateHolder expiredAnchor = issuerWithWindow(NOW.minusSeconds(120), NOW.minusSeconds(60));
        Function<ValidityPolicy, PlatformCertificateValidationService.Result> validate = policy ->
                PlatformCertificateValidationService.builder()
                        .issuerCertificate(expiredAnchor).trustAnchors(List.of(expiredAnchor))
                        .previousPlatformCertificates(List.of(expiredBase.toFile())).componentsJson(AFTER_DELTA)
                        .validityPolicy(policy).clock(CLOCK).build().validateDetailed(expiredDelta);

        PlatformCertificateValidationService.Result ignored = validate.apply(ValidityPolicy.IGNORED);
        Assertions.assertTrue(ignored.report().ok(), ignored.issues().toString());
        Assertions.assertEquals(CertificateValidity.EXPIRED, ignored.platformValidity());
        Assertions.assertEquals(CertificateValidity.EXPIRED, ignored.signerValidity().orElseThrow());

        // The default reports platform and signer validity, but the expired anchor fails the trust path, which also
        // rejects the base certificate it signed.
        PlatformCertificateValidationService.Result informational = validate.apply(ValidityPolicy.INFORMATIONAL);
        Assertions.assertTrue(informational.report().validityOk());
        Assertions.assertFalse(informational.report().trustOk());
        Assertions.assertFalse(informational.report().componentsOk());
        Assertions.assertEquals(informational.report(), validate.apply(null).report());

        PlatformCertificateValidationService.Result enforced = validate.apply(ValidityPolicy.ENFORCED);
        Assertions.assertFalse(enforced.report().validityOk());
        Assertions.assertFalse(enforced.report().trustOk());
        Assertions.assertFalse(enforced.report().componentsOk());
    }

    @Test
    void validityPolicyDecisions() {
        Assertions.assertFalse(ValidityPolicy.INFORMATIONAL.enforcesCertificates());
        Assertions.assertTrue(ValidityPolicy.INFORMATIONAL.enforcesTrustPaths());
        Assertions.assertTrue(ValidityPolicy.ENFORCED.enforcesCertificates());
        Assertions.assertTrue(ValidityPolicy.ENFORCED.enforcesTrustPaths());
        Assertions.assertFalse(ValidityPolicy.IGNORED.enforcesCertificates());
        Assertions.assertFalse(ValidityPolicy.IGNORED.enforcesTrustPaths());
        Assertions.assertEquals(ValidityPolicy.INFORMATIONAL, ValidityPolicy.orDefault(null));
        Assertions.assertEquals(ValidityPolicy.IGNORED, ValidityPolicy.orDefault(ValidityPolicy.IGNORED));
    }

    @Test
    void manifestInputsCannotBeCombined() throws Exception {
        HardwareManifestJsonHelper manifest = HardwareManifestJsonHelper.fromJson(Files.readString(COMPONENTS.toPath()));
        Assertions.assertThrows(IllegalArgumentException.class, () -> PlatformCertificateValidationService.builder()
                .componentsJson(COMPONENTS).componentsManifest(manifest).build());
        Assertions.assertThrows(IllegalArgumentException.class, () -> PlatformCertificateValidationService.builder()
                .componentsManifest(manifest).skipComponentValidation(true).build());
    }

    @Test
    void manifestJsonTextMatchesTheFileReader() throws Exception {
        HardwareManifestJsonHelper fromText = HardwareManifestJsonHelper.fromJson(Files.readString(COMPONENTS.toPath()));
        HardwareManifestJsonHelper fromFile = HardwareManifestJsonHelper.readComponents(COMPONENTS);
        Assertions.assertEquals(fromFile.pcV3(), fromText.pcV3());
        Assertions.assertEquals(fromFile.platformTraits(), fromText.platformTraits());
        Assertions.assertNull(HardwareManifestJsonHelper.fromJson(" "));
        Assertions.assertNull(HardwareManifestJsonHelper.fromJson(null));
        Assertions.assertNull(HardwareManifestJsonHelper.fromJson("{not json"));
    }

    @Test
    void algorithmOutsideTheListIsReportedOrRejectedByPolicy() throws Exception {
        PlatformCertificate certificate = PlatformCertificate.load(issue("algorithms", "ac", "20240101", "20300101", COMPONENTS, null).toFile());
        AlgorithmPreferences mlDsaOnly = AlgorithmPreferences.parse(List.of("ML-DSA-65"), null, AlgorithmPolicy.INFORMATIONAL);

        PlatformCertificateValidationService.Result informational = PlatformCertificateValidationService.builder()
                .issuerCertificate(issuer).componentsJson(COMPONENTS).clock(CLOCK).algorithmPreferences(mlDsaOnly).build()
                .validateDetailed(certificate);
        Assertions.assertTrue(informational.report().ok(), informational.issues().toString());
        Assertions.assertEquals(1, informational.algorithmFindings().size());
        Assertions.assertTrue(informational.issues().isEmpty());

        PlatformCertificateValidationService.Result enforced = PlatformCertificateValidationService.builder()
                .issuerCertificate(issuer).componentsJson(COMPONENTS).clock(CLOCK)
                .algorithmPreferences(mlDsaOnly.withPolicy(AlgorithmPolicy.ENFORCED)).build()
                .validateDetailed(certificate);
        Assertions.assertTrue(enforced.report().signatureOk(), "the signature itself still verifies");
        Assertions.assertFalse(enforced.report().algorithmsOk());
        Assertions.assertFalse(enforced.report().ok());
        Assertions.assertEquals(enforced.algorithmFindings(), enforced.issues());

        Assertions.assertTrue(service(false).validateDetailed(certificate).algorithmFindings().isEmpty(),
                "rsa-sha256 is in the default list");
        Assertions.assertEquals(ClientExitCodes.VALIDATION_FAILED.code(), RootCmd.commandLine().execute("validate",
                "-X", certificate.getFile().toString(), "--issuer-cert", CA_CERT, "--components-json", COMPONENTS.toString(),
                "--reference-time", NOW.toString(), "--accept-sig-alg", "ML-DSA-65", "--algorithm-policy", "enforced"));
        Assertions.assertEquals(0, RootCmd.commandLine().execute("validate",
                "-X", certificate.getFile().toString(), "--issuer-cert", CA_CERT, "--components-json", COMPONENTS.toString(),
                "--reference-time", NOW.toString(), "--accept-sig-alg", "ML-DSA-65"));
    }

    private PlatformCertificateValidationService service(boolean enforceValidity) {
        return PlatformCertificateValidationService.builder().issuerCertificate(issuer).componentsJson(COMPONENTS)
                .validityPolicy(enforceValidity ? ValidityPolicy.ENFORCED : ValidityPolicy.INFORMATIONAL).clock(CLOCK).build();
    }

    private Path issue(String name, String kind, String notBefore, String notAfter, File components,
                       Path previous) throws Exception {
        Path envelope = tempPath(name + ".json");
        Path certificate = tempPath(name + ".pem");
        List<String> args = new ArrayList<>(List.of("certgen", "--serial", previous == null ? "1" : "2",
                "--kind", kind, "--not-before", notBefore, "--not-after", notAfter,
                "--issuer-cert", CA_CERT, "--holder-cert", previous == null ? EK_CERT : previous.toString(),
                "--attributes-json", ATTRIBUTES, "--components-json", components.toString(),
                "--extensions-json", EXTENSIONS, "--sig-profile", "rsa-sha256", "--finalize",
                "--out", envelope.toString()));
        if (previous != null) args.addAll(List.of("--type", "delta", "--prev-pcert", previous.toString()));
        Assertions.assertEquals(0, RootCmd.commandLine().execute(args.toArray(String[]::new)));
        Assertions.assertEquals(0, RootCmd.commandLine().execute("assemble", "--in", envelope.toString(),
                "--out", certificate.toString(), "--pem", "--local-key", CA_KEY, "--issuer-cert", CA_CERT));
        Assertions.assertTrue(Files.exists(certificate));
        return certificate;
    }

    private int cliValidate(File certificate, boolean enforce) {
        List<String> args = new ArrayList<>(List.of("validate", "-X", certificate.toString(), "--issuer-cert", CA_CERT,
                "--components-json", COMPONENTS.toString(), "--reference-time", NOW.toString()));
        if (enforce) args.addAll(List.of("--validity-policy", "ENFORCED"));
        return RootCmd.commandLine().execute(args.toArray(String[]::new));
    }

    private X509CertificateHolder issuerWithWindow(Instant start, Instant end) throws Exception {
        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(issuer.getIssuer(), BigInteger.TEN,
                Date.from(start), Date.from(end), issuer.getSubject(), issuer.getSubjectPublicKeyInfo());
        for (ASN1ObjectIdentifier oid : issuer.getExtensions().getExtensionOIDs()) {
            builder.addExtension(issuer.getExtension(oid));
        }
        return builder.build(new JcaContentSignerBuilder("SHA256withRSA")
                .build(new JcaPEMKeyConverter().getPrivateKey(issuerKey)));
    }

    private X509CRLHolder crl(Instant start, Instant end) throws Exception {
        X509v2CRLBuilder builder = new X509v2CRLBuilder(issuer.getSubject(), Date.from(start));
        builder.setNextUpdate(Date.from(end));
        return builder.build(new JcaContentSignerBuilder("SHA256withRSA")
                .build(new JcaPEMKeyConverter().getPrivateKey(issuerKey)));
    }
}
