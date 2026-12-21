package paccor.json;

import java.io.File;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.asn1.x509.PolicyQualifierId;
import org.bouncycastle.asn1.x509.PolicyQualifierInfo;
import org.bouncycastle.asn1.x509.ReasonFlags;
import org.bouncycastle.asn1.x509.TargetInformation;
import org.bouncycastle.asn1.x509.Targets;
import org.bouncycastle.asn1.x509.UserNotice;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.io.EncodedObjectReader;
import paccor.tcg.credential.ASN1Utils;
import tools.jackson.core.exc.JacksonIOException;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

public class ExtensionsJsonHelperTest {
    @Test
    public void testLegacy() {
        String json = """
                {
                    "CERTIFICATEPOLICIES": [
                        {
                            "POLICYIDENTIFIER": "1.2.3",
                            "POLICYQUALIFIERS": [
                                {
                                    "POLICYQUALIFIERID": "USERNOTICE",
                                    "QUALIFIER": "TCG Trusted Platform Endorsement"
                                }
                            ]
                        }
                    ]
                }
                """;
        ExtensionsJsonHelper expected = ExtensionsJsonHelper.builder()
                .certificatePolicies(certificatePolicies(policyInformation(
                        "1.2.3",
                        new PolicyQualifierInfo(PolicyQualifierId.id_qt_unotice,
                                new UserNotice(null, "TCG Trusted Platform Endorsement")))))
                .build();

        JsonMapper.Builder mapperBuilder = JsonMapper.builder();
        ObjectMapper mapper = mapperBuilder.build();

        ExtensionsJsonHelper actual = mapper.readValue(json, ExtensionsJsonHelper.class);

        Assertions.assertNotNull(expected);
        Assertions.assertNotNull(actual);
        Assertions.assertEquals(expected, actual);
    }

    @Test
    public void testReadAuthorityInfoAccessAliasAndCase() {
        String json = """
            {
              "AUTHORITYINFOACCESS": [
                { "ACCESSMETHOD": "OCSP", "ACCESSLOCATION": "CN=Ocsp Responder" },
                { "ACCESSMETHOD": "CAISSUERS", "ACCESSLOCATION": "CN=CA Issuers" }
              ]
            }
            """;

        ExtensionsJsonHelper expected = ExtensionsJsonHelper.builder()
                .authorityInformationAccess(authorityInfoAccess(
                        new AccessDescription(AccessDescription.id_ad_ocsp,
                                new GeneralName(new X500Name("CN=Ocsp Responder"))),
                        new AccessDescription(AccessDescription.id_ad_caIssuers,
                                new GeneralName(new X500Name("CN=CA Issuers")))))
                .build();

        ObjectMapper mapper = JsonMapper.builder().build();
        ExtensionsJsonHelper actual = mapper.readValue(json, ExtensionsJsonHelper.class);

        Assertions.assertEquals(expected, actual);
    }

    @Test
    public void testReadAuthorityInfoAccessUriLocation() {
        String json = """
            {
              "AUTHORITYINFOACCESS": [
                { "ACCESSMETHOD": "OCSP", "ACCESSLOCATION": "https://ocsp.example.com" }
              ]
            }
            """;

        ExtensionsJsonHelper expected = ExtensionsJsonHelper.builder()
                .authorityInformationAccess(authorityInfoAccess(
                        new AccessDescription(AccessDescription.id_ad_ocsp,
                                new GeneralName(GeneralName.uniformResourceIdentifier, "https://ocsp.example.com"))))
                .build();

        ObjectMapper mapper = JsonMapper.builder().build();
        ExtensionsJsonHelper actual = mapper.readValue(json, ExtensionsJsonHelper.class);

        Assertions.assertEquals(expected, actual);
    }

    @Test
    public void testCrlDistAliasAndCase() {
        String json = """
            {
              "CRLDISTRIBUTION": [
                {
                  "DISTRIBUTIONNAME": { "TYPE": 0, "NAME": "CN=DP1" },
                  "REASON": 0,
                  "ISSUER": "CN=CRL Issuer"
                }
              ]
            }
            """;

        ExtensionsJsonHelper expected = ExtensionsJsonHelper.builder()
                .crlDistPoint(crlDistPoint(new DistributionPoint(
                        new DistributionPointName(0, new GeneralNames(new GeneralName(new X500Name("CN=DP1")))),
                        new ReasonFlags(0),
                        new GeneralNames(new GeneralName(new X500Name("CN=CRL Issuer"))))))
                .build();

        ObjectMapper mapper = JsonMapper.builder().build();
        ExtensionsJsonHelper actual = mapper.readValue(json, ExtensionsJsonHelper.class);

        Assertions.assertEquals(expected, actual);
    }

    @Test
    public void testCrlDistFullNameUriLocation() {
        String json = """
            {
              "CRLDISTRIBUTION": [
                {
                  "DISTRIBUTIONNAME": { "TYPE": 0, "NAME": "https://crl.example.com/platform.crl" },
                  "REASON": 0,
                  "ISSUER": "CN=CRL Issuer"
                }
              ]
            }
            """;

        ExtensionsJsonHelper expected = ExtensionsJsonHelper.builder()
                .crlDistPoint(crlDistPoint(new DistributionPoint(
                        new DistributionPointName(0, new GeneralNames(
                                new GeneralName(GeneralName.uniformResourceIdentifier, "https://crl.example.com/platform.crl"))),
                        new ReasonFlags(0),
                        new GeneralNames(new GeneralName(new X500Name("CN=CRL Issuer"))))))
                .build();

        ObjectMapper mapper = JsonMapper.builder().build();
        ExtensionsJsonHelper actual = mapper.readValue(json, ExtensionsJsonHelper.class);

        Assertions.assertEquals(expected, actual);
    }

    @Test
    public void testCrlDistAcceptsCrlUriAlias() {
        String json = """
            {
              "CRLDISTRIBUTION": [
                {
                  "DISTRIBUTIONNAME": { "TYPE": "fullName", "CRLURI": "https://crl.example.com/platform.crl" },
                  "REASON": 0,
                  "ISSUER": "CN=CRL Issuer"
                }
              ]
            }
            """;

        ExtensionsJsonHelper expected = ExtensionsJsonHelper.builder()
                .crlDistPoint(crlDistPoint(new DistributionPoint(
                        new DistributionPointName(0, new GeneralNames(
                                new GeneralName(GeneralName.uniformResourceIdentifier, "https://crl.example.com/platform.crl"))),
                        new ReasonFlags(0),
                        new GeneralNames(new GeneralName(new X500Name("CN=CRL Issuer"))))))
                .build();

        ObjectMapper mapper = JsonMapper.builder().build();
        ExtensionsJsonHelper actual = mapper.readValue(json, ExtensionsJsonHelper.class);

        Assertions.assertEquals(expected, actual);
    }

    @Test
    public void testCertificatePoliciesMultiplePoliciesAndQualifiers() {
        String json = """
            {
              "certificatePolicies": [
                {
                  "policyIdentifier": "1.2.3.4",
                  "policyQualifiers": [
                    { "policyQualifierId": "CPS", "qualifier": "https://example.com/cps" }
                  ]
                },
                {
                  "policyIdentifier": "2.999.1",
                  "policyQualifiers": [
                    { "policyQualifierId": "USERNOTICE", "qualifier": "Notice text" }
                  ]
                }
              ]
            }
            """;

        ExtensionsJsonHelper expected = ExtensionsJsonHelper.builder()
                .certificatePolicies(certificatePolicies(
                        policyInformation("1.2.3.4",
                                new PolicyQualifierInfo(PolicyQualifierId.id_qt_cps,
                                        new DERIA5String("https://example.com/cps"))),
                        policyInformation("2.999.1",
                                new PolicyQualifierInfo(PolicyQualifierId.id_qt_unotice,
                                        new UserNotice(null, "Notice text")))))
                .build();

        ObjectMapper mapper = JsonMapper.builder().build();
        ExtensionsJsonHelper actual = mapper.readValue(json, ExtensionsJsonHelper.class);

        Assertions.assertEquals(expected, actual);
    }

    @Test
    public void testKeyUsageNamesArray() {
        String json = """
            {
              "keyUsage": ["digitalSignature", "keyEncipherment"]
            }
            """;

        // digitalSignature (1) + keyEncipherment (4) = 5
        ExtensionsJsonHelper expected = ExtensionsJsonHelper.builder()
                .keyUsage(new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment))
                .build();

        ObjectMapper mapper = JsonMapper.builder().build();
        ExtensionsJsonHelper actual = mapper.readValue(json, ExtensionsJsonHelper.class);

        Assertions.assertEquals(expected, actual);
    }

    @Test
    public void testKeyUsageIntAndHexEqual() {
        String jsonInt = """
            { "keyUsage": 5 }
            """;
        String jsonHex = """
            { "keyUsage": "0x05" }
            """;

        KeyUsage expectedKU = new KeyUsage(5);

        ObjectMapper mapper = JsonMapper.builder().build();
        ExtensionsJsonHelper actualInt = mapper.readValue(jsonInt, ExtensionsJsonHelper.class);
        ExtensionsJsonHelper actualHex = mapper.readValue(jsonHex, ExtensionsJsonHelper.class);

        Assertions.assertEquals(expectedKU, actualInt.keyUsage());
        Assertions.assertEquals(expectedKU, actualHex.keyUsage());
        Assertions.assertEquals(actualInt, actualHex);
    }

    @Test
    public void testKeyUsageEmpty() {
        String json = """
            { "keyUsage": {} }
            """;

        ObjectMapper mapper = JsonMapper.builder().build();
        Assertions.assertThrows(JacksonIOException.class, () -> mapper.readValue(json, ExtensionsJsonHelper.class));
    }

    /**
     * An access description or policy that lacks a required field fails, naming the entry and the field, instead of
     * being left out or written incomplete.
     */
    @Test
    public void testIncompleteAccessDescriptionsAndPoliciesFail() {
        ObjectMapper mapper = JsonMapper.builder().build();
        Map<String, String> expectedMessages = Map.of(
                """
                { "AUTHORITYINFOACCESS": [ { "ACCESSMETHOD": "OCSP", "ACCESSLOCATION": "CN=Ocsp" }, { "ACCESSMETHOD": "OCSP" } ] }
                """, "Authority Information Access entry 2 has no accessLocation",
                """
                { "AUTHORITYINFOACCESS": "CN=Ocsp" }
                """, "Authority Information Access must be a list",
                """
                { "CERTIFICATEPOLICIES": [ { "POLICYQUALIFIERS": [] } ] }
                """, "Certificate policy 1 has no policyIdentifier",
                """
                { "CERTIFICATEPOLICIES": [ { "POLICYIDENTIFIER": "1.2.3", "POLICYQUALIFIERS": [ { "POLICYQUALIFIERID": "CPS" } ] } ] }
                """, "Certificate policy 1 qualifier 1 has no qualifier");
        expectedMessages.forEach((json, expected) -> {
            Exception e = Assertions.assertThrows(Exception.class, () -> mapper.readValue(json, ExtensionsJsonHelper.class), json);
            Assertions.assertTrue(rootMessage(e).contains(expected), rootMessage(e));
        });
    }

    /**
     * A single access description may be given as an object instead of a one-entry list.
     */
    @Test
    public void testSingleAccessDescriptionObjectIsRead() {
        ExtensionsJsonHelper actual = JsonMapper.builder().build().readValue("""
                { "AUTHORITYINFOACCESS": { "ACCESSMETHOD": "OCSP", "ACCESSLOCATION": "CN=Ocsp Responder" } }
                """, ExtensionsJsonHelper.class);

        Assertions.assertEquals(ExtensionsJsonHelper.builder()
                .authorityInformationAccess(authorityInfoAccess(new AccessDescription(AccessDescription.id_ad_ocsp,
                        new GeneralName(new X500Name("CN=Ocsp Responder")))))
                .build(), actual);
    }

    private static String rootMessage(Throwable e) {
        Throwable root = e;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        return String.valueOf(root.getMessage());
    }

    @Test
    public void testTargetInformationEncoding() throws Exception {
        String json = """
            { "targetInformation": [ { "FILE": "src/test/resources/ek_cert_2187.der" } ] }
            """;
        X509CertificateHolder ek = EncodedObjectReader.certificate(new File("src/test/resources/ek_cert_2187.der"))
                .orElseThrow();

        ExtensionsJsonHelper actual = JsonMapper.builder().build().readValue(json, ExtensionsJsonHelper.class);

        ASN1Sequence extension = ASN1Sequence.getInstance(actual.targetingInformation().getEncoded());
        Assertions.assertEquals(1, extension.size());
        Targets targets = Targets.getInstance(extension.getObjectAt(0));
        Assertions.assertEquals(1, targets.getTargets().length);
        GeneralName name = targets.getTargets()[0].getTargetName();
        Assertions.assertEquals(GeneralName.directoryName, name.getTagNo());
        RDN[] serialNumbers = X500Name.getInstance(name.getName()).getRDNs(BCStyle.SERIALNUMBER);
        Assertions.assertEquals(1, serialNumbers.length);
        Assertions.assertInstanceOf(DERPrintableString.class, serialNumbers[0].getFirst().getValue());
        Assertions.assertEquals(ek.getSerialNumber().toString(),
                ((DERPrintableString) serialNumbers[0].getFirst().getValue()).getString());
    }

    @Test
    public void testTargetAddsTheCertificateSerialNumber() throws Exception {
        X500Name subject = new X500Name(new RDN[] {new RDN(BCStyle.SERIALNUMBER, new DERPrintableString("DEVICE-1"))});
        KeyPair keyPair = KeyPairGenerator.getInstance("EC").generateKeyPair();
        Date notBefore = new Date();
        X509CertificateHolder certificate = new JcaX509v3CertificateBuilder(subject, BigInteger.valueOf(42),
                notBefore, new Date(notBefore.getTime() + 60_000L), subject, keyPair.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate()));

        GeneralName name = TargetingInformationJson.fromCertificate(certificate).getTargetName();

        List<String> serialNumbers = Arrays.stream(X500Name.getInstance(name.getName()).getRDNs(BCStyle.SERIALNUMBER))
                .map(rdn -> ((ASN1String) rdn.getFirst().getValue()).getString())
                .toList();
        Assertions.assertEquals(List.of("DEVICE-1", "42"), serialNumbers);
    }

    @Test
    public void testTargetInformationEmptyArray() {
        String json = """
            { "TARGETINFORMATION": [] }
            """;

        ExtensionsJsonHelper expected = ExtensionsJsonHelper.builder()
                .targetingInformation(targetInformation()) // empty
                .build();

        ObjectMapper mapper = JsonMapper.builder().build();
        ExtensionsJsonHelper actual = mapper.readValue(json, ExtensionsJsonHelper.class);

        Assertions.assertEquals(expected, actual);
    }

    @Test
    public void testIgnoresDerivedExtensionFields() {
        String json = """
            {
              "aki": { "der": "AA==" },
              "eku": ["1.2.3.4"],
              "ski": "AQ==",
              "basicConstraints": true,
              "keyUsage": ["digitalSignature"]
            }
            """;

        ExtensionsJsonHelper expected = ExtensionsJsonHelper.builder()
                .keyUsage(new KeyUsage(KeyUsage.digitalSignature))
                .build();

        ObjectMapper mapper = JsonMapper.builder().build();
        ExtensionsJsonHelper actual = mapper.readValue(json, ExtensionsJsonHelper.class);

        Assertions.assertEquals(expected, actual);
    }

    @Test
    public void testAllSupportedFields() {
        String json = """
            {
              "CERTIFICATEPOLICIES": [
                {
                  "POLICYIDENTIFIER": "1.2.840.113549.1.1.5",
                  "POLICYQUALIFIERS": [
                    { "POLICYQUALIFIERID": "CPS", "QUALIFIER": "https://example.com/cps" }
                  ]
                }
              ],
              "authorityInfoAccess": [
                { "accessMethod": "OCSP", "accessLocation": "CN=OCSP A" }
              ],
              "CRLDISTRIBUTION": [
                {
                  "distributionName": { "type": 0, "name": "CN=DP A" },
                  "reason": 0,
                  "issuer": "CN=Issuer A"
                }
              ],
              "KEYUSAGE": ["digitalSignature", "keyEncipherment"],
              "targetInformation": [ { "FILE": "src/test/resources/ek_cert_2187.der" } ]
            }
            """;

        ExtensionsJsonHelper expected = ExtensionsJsonHelper.builder()
                .certificatePolicies(certificatePolicies(policyInformation(
                        "1.2.840.113549.1.1.5",
                        new PolicyQualifierInfo(PolicyQualifierId.id_qt_cps,
                                new DERIA5String("https://example.com/cps")))))
                .authorityInformationAccess(authorityInfoAccess(
                        new AccessDescription(AccessDescription.id_ad_ocsp,
                                new GeneralName(new X500Name("CN=OCSP A")))))
                .crlDistPoint(crlDistPoint(new DistributionPoint(
                        new DistributionPointName(0, new GeneralNames(new GeneralName(new X500Name("CN=DP A")))),
                        new ReasonFlags(0),
                        new GeneralNames(new GeneralName(new X500Name("CN=Issuer A"))))))
                .keyUsage(new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment))
                .targetingInformation(targetInformation(TargetingInformationJson.fromCertificate(
                        EncodedObjectReader.certificate(new File("src/test/resources/ek_cert_2187.der")).orElseThrow())))
                .build();

        ObjectMapper mapper = JsonMapper.builder().build();
        ExtensionsJsonHelper actual = mapper.readValue(json, ExtensionsJsonHelper.class);

        Assertions.assertEquals(expected, actual);
    }

    private static CertificatePolicies certificatePolicies(PolicyInformation... policies) {
        return CertificatePolicies.getInstance(new DERSequence(ASN1Utils.toASN1EncodableVector(List.of(policies))));
    }

    private static PolicyInformation policyInformation(String oid, PolicyQualifierInfo... qualifiers) {
        return new PolicyInformation(
                new ASN1ObjectIdentifier(oid),
                new DERSequence(ASN1Utils.toASN1EncodableVector(List.of(qualifiers))));
    }

    private static AuthorityInformationAccess authorityInfoAccess(AccessDescription... descriptions) {
        return AuthorityInformationAccess.getInstance(
                new DERSequence(ASN1Utils.toASN1EncodableVector(List.of(descriptions))));
    }

    private static CRLDistPoint crlDistPoint(DistributionPoint... points) {
        return CRLDistPoint.getInstance(new DERSequence(ASN1Utils.toASN1EncodableVector(List.of(points))));
    }

    private static TargetInformation targetInformation(org.bouncycastle.asn1.x509.Target... targets) {
        return new TargetInformation(targets);
    }
}
