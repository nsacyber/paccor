package paccor.validator;

import java.io.File;
import java.math.BigInteger;
import java.util.Date;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.DisplayText;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.asn1.x509.PolicyQualifierId;
import org.bouncycastle.asn1.x509.PolicyQualifierInfo;
import org.bouncycastle.asn1.x509.UserNotice;
import org.bouncycastle.cert.AttributeCertificateHolder;
import org.bouncycastle.cert.AttributeCertificateIssuer;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2AttributeCertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.cert.CertSpecVersion;
import paccor.cert.PlatformCertificate;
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
    private static final ASN1ObjectIdentifier POLICY = new ASN1ObjectIdentifier("1.2.3");
    private static final String CPS = "https://example.com/cps";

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

    /**
     * Test that a certificate without the certificatePolicies extension fails.
     * @throws Exception if the certificate cannot be built
     */
    @Test
    void validate_failsWithoutCertificatePolicies() throws Exception {
        assertPolicyIssue(null, false, specification(1, 1, 19), "missing the required certificatePolicies");
    }

    /**
     * Test that the certificatePolicies extension must not be critical.
     * @throws Exception if the certificate cannot be built
     */
    @Test
    void validate_failsWhenCertificatePoliciesAreCritical() throws Exception {
        assertPolicyIssue(policies(policy(cps(CPS), notice(DisplayText.CONTENT_TYPE_UTF8STRING, SpecificationValidator.USER_NOTICE_TEXT))),
                true, specification(2, 0, 43), "SHALL be non-critical");
    }

    /**
     * Test when policy needs both a cPSuri and a userNotice.
     * @throws Exception if the certificate cannot be built
     */
    @Test
    void validate_failsWithoutAPolicyHavingBothQualifiers() throws Exception {
        assertPolicyIssue(policies(policy(cps(CPS)),
                        policy(notice(DisplayText.CONTENT_TYPE_UTF8STRING, SpecificationValidator.USER_NOTICE_TEXT))),
                false, specification(2, 0, 43), "both a cPSuri and a userNotice");
    }

    /**
     * Test that the cPSuri must be an HTTP URL.
     * @throws Exception if the certificate cannot be built
     */
    @Test
    void validate_failsWhenCpsUriIsNotHttp() throws Exception {
        assertPolicyIssue(policies(policy(cps("ftp://example.com/cps"),
                        notice(DisplayText.CONTENT_TYPE_UTF8STRING, SpecificationValidator.USER_NOTICE_TEXT))),
                false, specification(2, 0, 43), "SHALL be an HTTP URL");
    }

    /**
     * Test that userNotice must carry the TCG explicit text.
     * @throws Exception if the certificate cannot be built
     */
    @Test
    void validate_failsWithOtherUserNoticeText() throws Exception {
        assertPolicyIssue(policies(policy(cps(CPS), notice(DisplayText.CONTENT_TYPE_UTF8STRING, "Some Endorsement"))),
                false, specification(2, 0, 43), "not \"Some Endorsement\"");
    }

    /**
     * Test that version 2.0 and later require the explicit text as a UTF8String. v1.1 accepts any DisplayText.
     * @throws Exception if the certificate cannot be built
     */
    @Test
    void validate_requiresUtf8NoticeTextFromVersion2() throws Exception {
        CertificatePolicies visible = policies(policy(cps(CPS),
                notice(DisplayText.CONTENT_TYPE_VISIBLESTRING, SpecificationValidator.USER_NOTICE_TEXT)));
        assertPolicyIssue(visible, false, specification(2, 0, 43), "encoded as a UTF8String");

        SpecificationValidationReport report = SpecificationValidator.validate(PlatformCertificate.load(
                certificateWithPolicies(visible, false, TCGObjectIdentifier.tcgAtTcgCredentialSpecification, specification(1, 1, 19))));
        Assertions.assertTrue(report.ok(), report.issues().toString());
    }

    /**
     * Test that v1.1 needs only the userNotice.
     * @throws Exception if the certificate cannot be built
     */
    @Test
    void validate_version1NeedsOnlyTheUserNotice() throws Exception {
        CertificatePolicies noticeOnly = policies(policy(
                notice(DisplayText.CONTENT_TYPE_VISIBLESTRING, SpecificationValidator.USER_NOTICE_TEXT)));
        SpecificationValidationReport report = SpecificationValidator.validate(PlatformCertificate.load(
                certificateWithPolicies(noticeOnly, true, TCGObjectIdentifier.tcgAtTcgCredentialSpecification, specification(1, 1, 19))));
        Assertions.assertTrue(report.ok(), report.issues().toString());

        assertPolicyIssue(policies(policy(cps(CPS))), false, specification(1, 1, 19), "has a userNotice qualifier");
        assertPolicyIssue(policies(policy(notice(DisplayText.CONTENT_TYPE_UTF8STRING, "Some Endorsement"))), false,
                specification(1, 1, 19), "not \"Some Endorsement\"");
    }

    /**
     * One policy meeting every requirement is enough.
     * @throws Exception if the certificate cannot be built
     */
    @Test
    void validate_acceptsOneCompliantPolicyAmongOthers() throws Exception {
        CertificatePolicies policies = policies(
                policy(cps("not a url"), notice(DisplayText.CONTENT_TYPE_UTF8STRING, "Other")),
                policy(cps(CPS), notice(DisplayText.CONTENT_TYPE_UTF8STRING, SpecificationValidator.USER_NOTICE_TEXT)));
        SpecificationValidationReport report = SpecificationValidator.validate(PlatformCertificate.load(
                certificateWithPolicies(policies, false, TCGObjectIdentifier.tcgAtTcgCredentialSpecification, specification(2, 0, 43))));

        Assertions.assertTrue(report.ok(), report.issues().toString());
    }

    private static void assertPolicyIssue(CertificatePolicies policies, boolean critical,
                                          TCGSpecificationVersion declared, String expected) throws Exception {
        SpecificationValidationReport report = SpecificationValidator.validate(PlatformCertificate.load(
                certificateWithPolicies(policies, critical, TCGObjectIdentifier.tcgAtTcgCredentialSpecification, declared)));

        Assertions.assertFalse(report.ok());
        Assertions.assertTrue(report.issues().stream().anyMatch(issue -> issue.contains(expected)), report.issues().toString());
    }

    private static CertificatePolicies policies(PolicyInformation... policies) {
        return new CertificatePolicies(policies);
    }

    private static PolicyInformation policy(PolicyQualifierInfo... qualifiers) {
        return new PolicyInformation(POLICY, new DERSequence(qualifiers));
    }

    private static PolicyQualifierInfo cps(String uri) {
        return new PolicyQualifierInfo(uri);
    }

    private static PolicyQualifierInfo notice(int type, String text) {
        return new PolicyQualifierInfo(PolicyQualifierId.id_qt_unotice, new UserNotice(null, new DisplayText(type, text)));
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
        return certificateWithPolicies(policies(policy(cps(CPS),
                notice(DisplayText.CONTENT_TYPE_UTF8STRING, SpecificationValidator.USER_NOTICE_TEXT))), false, attributes);
    }

    /**
     * A platform attribute certificate with the given certificate policies and attributes, as OID and value pairs,
     * signed by the test CA.
     */
    private static byte[] certificateWithPolicies(CertificatePolicies policies, boolean critical, Object... attributes)
            throws Exception {
        X509CertificateHolder ca = EncodedObjectReader.certificate(new File(CA_CERT)).orElseThrow();
        PrivateKeyInfo key = EncodedObjectReader.privateKey(new File(CA_KEY)).orElseThrow();
        Date now = new Date();
        X509v2AttributeCertificateBuilder builder = new X509v2AttributeCertificateBuilder(
                new AttributeCertificateHolder(ca), new AttributeCertificateIssuer(ca.getSubject()), BigInteger.TEN,
                new Date(now.getTime() - DAY), new Date(now.getTime() + DAY));
        for (int i = 0; i < attributes.length; i += 2) {
            builder.addAttribute((ASN1ObjectIdentifier) attributes[i], (ASN1Encodable) attributes[i + 1]);
        }
        if (policies != null) {
            builder.addExtension(Extension.certificatePolicies, critical, policies);
        }
        return builder.build(new JcaContentSignerBuilder("SHA256withRSA")
                .build(new JcaPEMKeyConverter().getPrivateKey(key))).getEncoded();
    }
}
