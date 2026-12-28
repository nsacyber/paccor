package paccor.cert;

import java.io.File;
import java.io.FileReader;
import java.io.Reader;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.Target;
import org.bouncycastle.cert.AttributeCertificateHolder;
import org.bouncycastle.cert.AttributeCertificateIssuer;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2AttributeCertificateBuilder;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import paccor.cli.ClientExitCodes;
import paccor.cli.RootCmd;
import paccor.io.EncodedObjectReader;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Tests whether platform certificates are bound to EK certificates through their holder, cryptographic anchors or
 * Targeting Information, with certificates made by certgen and assemble.
 */
class EndorsementCertificateBindingTest {

    private static final String TESTGEN = "src/test/resources/sample_testgen1/";

    private static final String CA_CERT = TESTGEN + "PCTestCA.example.com.pem";

    private static final String CA_KEY = TESTGEN + "private.pem";

    private static final String HOLDER_EK = TESTGEN + "ek.crt";

    private static final String OTHER_EK = "src/test/resources/ek_cert_2187.der";

    private static final ObjectMapper MAPPER = JsonMapper.builder().build();

    @TempDir
    private Path work;

    private final X509CertificateHolder holderEk = certificate(HOLDER_EK);

    private final X509CertificateHolder otherEk = certificate(OTHER_EK);

    /**
     * An attribute certificate is bound to the EK certificate its holder names, and no other.
     */
    @Test
    void attributeCertificateIsBoundThroughItsHolder() throws Exception {
        PlatformCertificate base = issue("base", attributes(TESTGEN + "localhost-policyreference-v2.json", null),
                TESTGEN + "extentions.json", "--holder-cert", HOLDER_EK);

        Assertions.assertTrue(EndorsementCertificateBinding.holderNames(base, holderEk));
        Assertions.assertTrue(EndorsementCertificateBinding.isBoundTo(base, holderEk));
        Assertions.assertFalse(EndorsementCertificateBinding.isBoundTo(base, otherEk));
    }

    /**
     * An attribute certificate is also bound to the EK certificate its cryptographic anchors identify by the hash over
     * its signature.
     */
    @Test
    void attributeCertificateIsBoundThroughItsCryptographicAnchors() throws Exception {
        PlatformCertificate base = issue("anchored", attributes(TESTGEN + "localhost-policyreference-v2.json",
                hashedIdentifier(otherEk)), TESTGEN + "extentions.json", "--holder-cert", HOLDER_EK);

        Assertions.assertTrue(EndorsementCertificateBinding.isBoundTo(base, holderEk));
        Assertions.assertTrue(EndorsementCertificateBinding.anchorsReference(base, otherEk));
        Assertions.assertTrue(EndorsementCertificateBinding.isBoundTo(base, otherEk));
    }

    @Test
    void publicKeyCertificateIsBoundOnlyThroughItsCryptographicAnchors() throws Exception {
        Path subjectKey = work.resolve("subject_key.der");
        Files.write(subjectKey, certificate(CA_CERT).getSubjectPublicKeyInfo().getEncoded());
        PlatformCertificate pkc = issue("pkc", attributes(TESTGEN + "localhost-policyreference-v2.json",
                genericIdentifier(otherEk)), TESTGEN + "extentionspkc.json", "--kind", "PKC",
                "--subject-key", subjectKey.toString(), "--subject-dn", "C=US,O=Example,CN=Platform");

        Assertions.assertFalse(EndorsementCertificateBinding.holderNames(pkc, otherEk));
        Assertions.assertTrue(EndorsementCertificateBinding.isBoundTo(pkc, otherEk));
        Assertions.assertFalse(EndorsementCertificateBinding.isBoundTo(pkc, holderEk));
    }

    /**
     * A delta can add an EK certificate in its cryptographic anchors that its base does not reference.
     */
    @Test
    void deltaBindsTheChainToTheEkItsAnchorsAdd() throws Exception {
        Path basePath = work.resolve("base.pem");
        PlatformCertificate base = issue("base", attributes(TESTGEN + "localhost-policyreference-v2.json", null),
                TESTGEN + "extentions.json", "--holder-cert", HOLDER_EK);
        PlatformCertificate delta = issue("delta", attributes(TESTGEN + "localhost-policyreference-v2.json",
                genericIdentifier(otherEk)), TESTGEN + "extentions.json", "--holder-cert", basePath.toString(),
                "--prev-pcert", basePath.toString());

        Assertions.assertFalse(EndorsementCertificateBinding.isBoundTo(base, otherEk));
        Assertions.assertTrue(EndorsementCertificateBinding.isBoundTo(delta, otherEk));
        Assertions.assertTrue(EndorsementCertificateBinding.isBoundTo(List.of(base, delta), otherEk));
        Assertions.assertFalse(EndorsementCertificateBinding.isBoundTo(List.of(base), otherEk));
    }

    /**
     * A Platform Certificate 1.1 is bound to the additional EK certificate its Targeting Information names.
     */
    @Test
    void pc11IsBoundThroughItsTargetingInformation() throws Exception {
        ObjectNode extensions = (ObjectNode) MAPPER.readTree(new File(TESTGEN + "extentions.json"));
        extensions.putArray("TARGETINGINFORMATION").addObject().put("FILE", OTHER_EK);
        Path extensionsPath = work.resolve("targeted_extensions.json");
        Files.writeString(extensionsPath, MAPPER.writeValueAsString(extensions));
        PlatformCertificate pc11 = issue("targeted", attributes(TESTGEN + "localhost-policyreference.json", null),
                extensionsPath.toString(), "--holder-cert", HOLDER_EK);

        Assertions.assertTrue(EndorsementCertificateBinding.isBoundTo(pc11, holderEk));
        Assertions.assertTrue(EndorsementCertificateBinding.targetingInformationReferences(pc11, otherEk));
        Assertions.assertTrue(EndorsementCertificateBinding.isBoundTo(pc11, otherEk));
    }

    /**
     * Targeting Information written as a sequence of Target, with fallbacks.
     */
    @Test
    void targetingInformationWithoutTheTargetsLevelIsRead() throws Exception {
        List<RDN> rdns = new ArrayList<>(List.of(otherEk.getSubject().getRDNs()));
        rdns.add(new RDN(BCStyle.SERIALNUMBER, new DERPrintableString(otherEk.getSerialNumber().toString())));
        X500Name target = new X500Name(rdns.toArray(RDN[]::new));
        ASN1EncodableVector targets = new ASN1EncodableVector();
        targets.add(new Target(Target.targetName, new GeneralName(target)));
        X509CertificateHolder ca = certificate(CA_CERT);
        X509v2AttributeCertificateBuilder builder = new X509v2AttributeCertificateBuilder(
                new AttributeCertificateHolder(holderEk), new AttributeCertificateIssuer(ca.getSubject()),
                BigInteger.ONE, new Date(0), new Date());
        builder.addExtension(Extension.targetInformation, true, new DERSequence(targets));
        PlatformCertificate certificate = PlatformCertificate.fromAttributeCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(caKey())).getEncoded());

        Assertions.assertNotNull(certificate);
        Assertions.assertTrue(EndorsementCertificateBinding.targetingInformationReferences(certificate, otherEk));
        Assertions.assertFalse(EndorsementCertificateBinding.targetingInformationReferences(certificate, holderEk));
    }

    /**
     * Test that a serial number is returned when a certificate's holder and cryptographic anchors name an
     * EK certificate by issuer and serial number.
     * An anchor with only a hash over the signature won't return a SN. It is still an additional reference.
     */
    @Test
    void serialNumbersComeFromTheHolderAndGenericAnchors() throws Exception {
        PlatformCertificate plain = issue("plain", attributes(TESTGEN + "localhost-policyreference-v2.json", null),
                TESTGEN + "extentions.json", "--holder-cert", HOLDER_EK);
        PlatformCertificate generic = issue("generic", attributes(TESTGEN + "localhost-policyreference-v2.json",
                genericIdentifier(otherEk)), TESTGEN + "extentions.json", "--holder-cert", HOLDER_EK);
        PlatformCertificate hashed = issue("hashed", attributes(TESTGEN + "localhost-policyreference-v2.json",
                hashedIdentifier(otherEk)), TESTGEN + "extentions.json", "--holder-cert", HOLDER_EK);

        Assertions.assertFalse(EndorsementCertificateBinding.hasAdditionalReferences(plain));
        Assertions.assertEquals(List.of(holderEk.getSerialNumber()), EndorsementCertificateBinding.serialNumbers(plain));
        Assertions.assertTrue(EndorsementCertificateBinding.hasAdditionalReferences(generic));
        Assertions.assertEquals(List.of(holderEk.getSerialNumber(), otherEk.getSerialNumber()),
                EndorsementCertificateBinding.serialNumbers(generic));
        Assertions.assertTrue(EndorsementCertificateBinding.hasAdditionalReferences(hashed));
        Assertions.assertEquals(List.of(holderEk.getSerialNumber()), EndorsementCertificateBinding.serialNumbers(hashed));
    }

    /**
     * A public key platform certificate has no holder. Test that only its cryptographic anchors give serial numbers.
     */
    @Test
    void publicKeyCertificateSerialNumbersComeFromItsAnchors() throws Exception {
        Path subjectKey = work.resolve("subject_key.der");
        Files.write(subjectKey, certificate(CA_CERT).getSubjectPublicKeyInfo().getEncoded());
        PlatformCertificate pkc = issue("pkc", attributes(TESTGEN + "localhost-policyreference-v2.json",
                genericIdentifier(otherEk)), TESTGEN + "extentionspkc.json", "--kind", "PKC",
                "--subject-key", subjectKey.toString(), "--subject-dn", "C=US,O=Example,CN=Platform");

        Assertions.assertEquals(List.of(otherEk.getSerialNumber()), EndorsementCertificateBinding.serialNumbers(pkc));
    }

    /**
     * The Targeting Information of a Platform Certificate 1.1 lists the additional EK certificate's serial number.
     */
    @Test
    void pc11TargetingInformationGivesSerialNumbers() throws Exception {
        ObjectNode extensions = (ObjectNode) MAPPER.readTree(new File(TESTGEN + "extentions.json"));
        extensions.putArray("TARGETINGINFORMATION").addObject().put("FILE", OTHER_EK);
        Path extensionsPath = work.resolve("targeted_extensions.json");
        Files.writeString(extensionsPath, MAPPER.writeValueAsString(extensions));
        PlatformCertificate pc11 = issue("targeted", attributes(TESTGEN + "localhost-policyreference.json", null),
                extensionsPath.toString(), "--holder-cert", HOLDER_EK);

        Assertions.assertTrue(EndorsementCertificateBinding.hasAdditionalReferences(pc11));
        List<BigInteger> serials = EndorsementCertificateBinding.serialNumbers(pc11);
        Assertions.assertEquals(holderEk.getSerialNumber(), serials.getFirst());
        Assertions.assertTrue(serials.contains(otherEk.getSerialNumber()), serials.toString());
    }

    /**
     * Test the holder of a Platform Certificate 1.1 delta.
     */
    @Test
    void pc11DeltaHolderNamesItsBase() throws Exception {
        Path basePath = work.resolve("base11.pem");
        PlatformCertificate base = issue("base11", attributes(TESTGEN + "localhost-policyreference.json", null),
                TESTGEN + "extentions.json", "--holder-cert", HOLDER_EK);
        PlatformCertificate delta = issue("delta11", attributes(TESTGEN + "localhost-policyreference.json", null),
                TESTGEN + "extentions.json", "--holder-cert", basePath.toString(), "--type", "delta");

        Assertions.assertEquals(CertSpecVersion.V1_1, delta.resolvedSpecVersion());
        Assertions.assertTrue(delta.previousPlatformCertificateTraits().isEmpty());
        Assertions.assertEquals(List.of(), EndorsementCertificateBinding.serialNumbers(delta));
        Assertions.assertTrue(delta.buildsOn(base));
        Assertions.assertFalse(base.buildsOn(delta));
    }

    /**
     * Issues a platform certificate with certgen and assemble from the sample CA, its component list and the given
     * attributes and extensions.
     */
    private PlatformCertificate issue(String name, Path attributes, String extensions, String... args) {
        Path envelope = work.resolve(name + ".json");
        Path certificate = work.resolve(name + ".pem");
        List<String> certgen = new ArrayList<>(List.of("certgen", "-q", "--serial", "1",
                "--not-before", "20240101", "--not-after", "20300101", "--issuer-cert", CA_CERT,
                "--attributes-json", attributes.toString(),
                "--components-json", TESTGEN + "localhost-componentlist.json",
                "--extensions-json", extensions, "--sig-profile", "rsa-sha256", "--finalize",
                "--out", envelope.toString()));
        certgen.addAll(List.of(args));
        Assertions.assertEquals(ClientExitCodes.SUCCESS.code(),
                RootCmd.commandLine().execute(certgen.toArray(String[]::new)), "certgen " + name);
        Assertions.assertEquals(ClientExitCodes.SUCCESS.code(), RootCmd.commandLine().execute("assemble", "-q",
                "--in", envelope.toString(), "--out", certificate.toString(), "--pem", "--local-key", CA_KEY,
                "--issuer-cert", CA_CERT), "assemble " + name);
        PlatformCertificate loaded = PlatformCertificate.load(certificate.toFile());
        Assertions.assertNotNull(loaded, name);
        return loaded;
    }

    /**
     * An attributes JSON file with a cryptographicAnchors trait of category tcg-tr-cat-EKCertificate
     * when an identifier is given.
     */
    private Path attributes(String base, JsonNode identifier) throws Exception {
        ObjectNode attributes = (ObjectNode) MAPPER.readTree(new File(base));
        if (identifier != null) {
            ArrayNode anchors = attributes.putArray("CRYPTOGRAPHICANCHORS");
            anchors.addObject()
                    .put("traitId", "2.23.133.19.1.2")
                    .put("traitCategory", "2.23.133.19.2.15")
                    .put("traitRegistry", "2.23.133.19.3.1")
                    .set("traitValue", identifier);
        }
        Path path = Files.createTempFile(work, "attributes", ".json");
        Files.writeString(path, MAPPER.writeValueAsString(attributes));
        return path;
    }

    /**
     * A CertificateIdentifier naming a certificate by issuer and serial number.
     */
    private static JsonNode genericIdentifier(X509CertificateHolder certificate) {
        ObjectNode identifier = MAPPER.createObjectNode();
        identifier.putObject("GENERICCERTIDENTIFIER")
                .put("ISSUER", certificate.getIssuer().toString())
                .put("SERIAL", certificate.getSerialNumber().toString());
        return identifier;
    }

    /**
     * A CertificateIdentifier naming a certificate by the SHA-384 hash over its signature.
     */
    private static JsonNode hashedIdentifier(X509CertificateHolder certificate) throws Exception {
        ObjectNode identifier = MAPPER.createObjectNode();
        identifier.putObject("HASHEDCERTIDENTIFIER")
                .put("HASHALGORITHM", "2.16.840.1.101.3.4.2.2")
                .put("HASH", Base64.getEncoder().encodeToString(
                        MessageDigest.getInstance("SHA-384").digest(certificate.getSignature())));
        return identifier;
    }

    private static X509CertificateHolder certificate(String file) {
        return EncodedObjectReader.certificate(new File(file)).orElseThrow();
    }

    private static PrivateKey caKey() throws Exception {
        try (Reader reader = new FileReader(CA_KEY); PEMParser parser = new PEMParser(reader)) {
            Object parsed = parser.readObject();
            JcaPEMKeyConverter converter = new JcaPEMKeyConverter();
            return parsed instanceof PEMKeyPair pair
                    ? converter.getKeyPair(pair).getPrivate()
                    : converter.getPrivateKey(PrivateKeyInfo.getInstance(parsed));
        }
    }
}
