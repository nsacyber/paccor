package paccor.validator;

import paccor.cert.CertSpecVersion;
import paccor.cert.PlatformCertificate;
import java.io.File;
import java.math.BigInteger;
import java.util.Date;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.cert.AttributeCertificateHolder;
import org.bouncycastle.cert.AttributeCertificateIssuer;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2AttributeCertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.io.EncodedObjectReader;
import paccor.tcg.credential.ASN1Utils;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TCGSpecificationVersion;

public class SpecificationValidatorTest {
    private static final File ATTRIBUTE_CERT =
            new File("src/test/resources/sample_testgen1/platform_cert.20250909102720.crt");
    private static final File PUBLIC_KEY_CERT =
            new File("src/test/resources/TestCA.cert.example.pem");
    private static final String CA_CERT = "src/test/resources/sample_testgen1/PCTestCA.example.com.pem";
    private static final String CA_KEY = "src/test/resources/sample_testgen1/private.pem";
    private static final long DAY = 24L * 60 * 60 * 1000;

    @Test
    void inferExpectedSpecVersion_mapsSupportedFamilies() {
        Assertions.assertEquals(
                CertSpecVersion.V1_0,
                CertSpecVersion.fromTcgSpecVersion(
                        TCGSpecificationVersion.builder()
                                .majorVersion(ASN1Utils.getInteger(1))
                                .minorVersion(ASN1Utils.getInteger(0))
                                .revision(ASN1Utils.getInteger(2))
                                .build()));
        Assertions.assertEquals(
                CertSpecVersion.V1_1,
                CertSpecVersion.fromTcgSpecVersion(
                        TCGSpecificationVersion.builder()
                                .majorVersion(ASN1Utils.getInteger(1))
                                .minorVersion(ASN1Utils.getInteger(1))
                                .revision(ASN1Utils.getInteger(17))
                                .build()));
        Assertions.assertEquals(
                CertSpecVersion.V2_0,
                CertSpecVersion.fromTcgSpecVersion(TCGSpecificationVersion.builder()
                        .majorVersion(ASN1Utils.getInteger(2))
                        .minorVersion(ASN1Utils.getInteger(0))
                        .revision(ASN1Utils.getInteger(43))
                        .build()));
        Assertions.assertEquals(
                CertSpecVersion.V2_0,
                CertSpecVersion.fromTcgSpecVersion(TCGSpecificationVersion.builder()
                        .majorVersion(ASN1Utils.getInteger(2))
                        .minorVersion(ASN1Utils.getInteger(1))
                        .revision(ASN1Utils.getInteger(0))
                        .build()));
    }

    @Test
    void validate_readsDeclaredSpecificationFromAttributeCertificate() {
        SpecificationValidationReport report = SpecificationValidator.validate(PlatformCertificate.load(ATTRIBUTE_CERT));
        Assertions.assertEquals(CertSpecVersion.V1_1, report.expectedSpecVersion());
        Assertions.assertNotNull(report.actualSpecVersion());
    }

    @Test
    void validate_acceptsDeclaredSpecificationWithoutPlatformConfiguration() throws Exception {
        SpecificationValidationReport report = SpecificationValidator.validate(PlatformCertificate.load(
                attributeCertificate(TCGObjectIdentifier.tcgAtTcgCredentialSpecification, specification(1, 1, 19))));

        Assertions.assertTrue(report.ok(), report.issues().toString());
        Assertions.assertNull(report.actualSpecVersion());
        Assertions.assertEquals(CertSpecVersion.V1_1, report.expectedSpecVersion());
    }

    /**
     * A platform configuration of another version than the declared specification still fails.
     * @throws Exception if the certificate cannot be built
     */
    @Test
    void validate_failsWhenPlatformConfigurationVersionDiffersFromDeclared() throws Exception {
        SpecificationValidationReport report = SpecificationValidator.validate(PlatformCertificate.load(attributeCertificate(
                TCGObjectIdentifier.tcgAtTcgCredentialSpecification, specification(2, 0, 43),
                TCGObjectIdentifier.tcgAtPlatformConfigurationV2, new DERSequence())));

        Assertions.assertFalse(report.ok());
        Assertions.assertEquals(CertSpecVersion.V1_1, report.actualSpecVersion());
        Assertions.assertTrue(report.issues().stream().anyMatch(issue -> issue.contains("but expected 2.0")), report.issues().toString());
    }

    @Test
    void validate_failsWhenCertificateLacksSpecificationMaterial() {
        SpecificationValidationReport report = SpecificationValidator.validate(PlatformCertificate.load(PUBLIC_KEY_CERT));
        Assertions.assertFalse(report.ok());
        Assertions.assertTrue(report.issues().stream().anyMatch(issue -> issue.contains("missing required")));
        Assertions.assertTrue(report.issues().stream().anyMatch(issue -> issue.contains("Could not infer")));
    }

    private static TCGSpecificationVersion specification(int major, int minor, int revision) {
        return TCGSpecificationVersion.builder()
                .majorVersion(ASN1Utils.getInteger(major))
                .minorVersion(ASN1Utils.getInteger(minor))
                .revision(ASN1Utils.getInteger(revision))
                .build();
    }

    /**
     * A platform attribute certificate with the given attributes, as OID and value pairs, signed by the test CA.
     */
    private static byte[] attributeCertificate(Object... attributes) throws Exception {
        X509CertificateHolder ca = EncodedObjectReader.certificate(new File(CA_CERT)).orElseThrow();
        PrivateKeyInfo key = EncodedObjectReader.privateKey(new File(CA_KEY)).orElseThrow();
        Date now = new Date();
        X509v2AttributeCertificateBuilder builder = new X509v2AttributeCertificateBuilder(
                new AttributeCertificateHolder(ca), new AttributeCertificateIssuer(ca.getSubject()), BigInteger.TEN,
                new Date(now.getTime() - DAY), new Date(now.getTime() + DAY));
        for (int i = 0; i < attributes.length; i += 2) {
            builder.addAttribute((ASN1ObjectIdentifier) attributes[i], (ASN1Encodable) attributes[i + 1]);
        }
        return builder.build(new JcaContentSignerBuilder("SHA256withRSA")
                .build(new JcaPEMKeyConverter().getPrivateKey(key))).getEncoded();
    }
}
