package paccor.crypto;

import java.math.BigInteger;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.io.EncodedObjectReader;
import paccor.tcg.credential.TCGObjectIdentifier;

/**
 * Path validation as used for EK, IDevID, and issuer chains: certificate policies, path validity enforcement,
 * failure reasons, and leaf certificate validation.
 */
class IssuerCertificateCheckerPathTest {
    private static final Path RESOURCES = Path.of("src/test/resources");
    private static final AlgorithmIdentifier ML_DSA_65 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_ml_dsa_65);
    private static final Instant NOW = Instant.parse("2027-01-15T00:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final Date START = Date.from(NOW.minusSeconds(60));
    private static final Date END = Date.from(NOW.plusSeconds(60));

    @Test
    void criticalCertificatePoliciesOnAnIntermediateAreAccepted() throws Exception {
        X509CertificateHolder anchor = anchor();
        X509CertificateHolder intermediate = issue(anchor, "CN=Vendor EK Intermediate", START, END, true,
                new Extension(Extension.certificatePolicies, true,
                        new CertificatePolicies(new PolicyInformation(new ASN1ObjectIdentifier("1.2.3.4.5"))).getEncoded()));

        TrustPathResult result = new IssuerCertificateChecker(CLOCK).validateTrustPathDetailed(intermediate, List.of(intermediate, anchor));

        Assertions.assertTrue(result.ok(), result.issues().toString());
        Assertions.assertEquals(List.of(intermediate, anchor), result.path());
    }

    @Test
    void criticalPolicyConstraintsStayUnprocessedAndAreRejected() throws Exception {
        X509CertificateHolder anchor = anchor();
        X509CertificateHolder intermediate = issue(anchor, "CN=Constrained Intermediate", START, END, true,
                new Extension(Extension.policyConstraints, true,
                        new DERSequence(new DERTaggedObject(false, 0, new ASN1Integer(0))).getEncoded()));

        TrustPathResult result = new IssuerCertificateChecker(CLOCK).validateTrustPathDetailed(intermediate, List.of(intermediate, anchor));

        Assertions.assertFalse(result.ok());
        Assertions.assertTrue(result.issues().getFirst().contains("policyConstraints"), result.issues().toString());
    }

    @Test
    void pathValidityCanBeIgnored() throws Exception {
        X509CertificateHolder anchor = anchor();
        X509CertificateHolder expired = issue(anchor, "CN=Expired Intermediate",
                Date.from(NOW.minusSeconds(120)), Date.from(NOW.minusSeconds(60)), true);

        TrustPathResult enforced = new IssuerCertificateChecker(CLOCK).validateTrustPathDetailed(expired, List.of(expired, anchor));
        Assertions.assertFalse(enforced.ok());
        Assertions.assertTrue(enforced.issues().getFirst().contains("EXPIRED"), enforced.issues().toString());

        Assertions.assertTrue(new IssuerCertificateChecker(CLOCK, false).validateTrustPath(expired, List.of(expired, anchor)));
    }

    @Test
    void missingIssuerAndMissingAnchorAreExplained() throws Exception {
        X509CertificateHolder anchor = anchor();
        X509CertificateHolder intermediate = issue(anchor, "CN=Intermediate", START, END, true);
        X509CertificateHolder leaf = issue(intermediate, "CN=Leaf", START, END, false);
        IssuerCertificateChecker checker = new IssuerCertificateChecker(CLOCK);

        TrustPathResult missingIntermediate = checker.validateTrustPathDetailed(leaf, List.of(anchor));
        Assertions.assertFalse(missingIntermediate.ok());
        Assertions.assertTrue(missingIntermediate.issues().stream().anyMatch(issue -> issue.contains("No supplied certificate named CN=Intermediate")),
                missingIntermediate.issues().toString());

        TrustPathResult noAnchor = checker.validateTrustPathDetailed(leaf, List.of(intermediate));
        Assertions.assertEquals(List.of("No self-signed trust anchor was supplied."), noAnchor.issues());

        TrustPathResult noStart = checker.validateTrustPathDetailed(null, List.of(anchor));
        Assertions.assertFalse(noStart.ok());
    }

    @Test
    void leafCertificatesAreValidatedThroughTheirIssuer() throws Exception {
        X509CertificateHolder anchor = anchor();
        X509CertificateHolder intermediate = issue(anchor, "CN=Intermediate", START, END, true);
        X509CertificateHolder ek = issue(intermediate, "", START, END, false,
                new Extension(Extension.subjectAlternativeName, true, new GeneralNames(new GeneralName(new X500Name(
                        new org.bouncycastle.asn1.x500.RDN[] {new org.bouncycastle.asn1.x500.RDN(
                                TCGObjectIdentifier.tcgAtTpmManufacturer, new DERUTF8String("id:00000000"))}))).getEncoded()));
        IssuerCertificateChecker checker = new IssuerCertificateChecker(CLOCK);

        Assertions.assertTrue(checker.validateSignature(ek, intermediate));
        X509CertificateHolder otherKeyAnchor = EncodedObjectReader.certificate(RESOURCES.resolve("TestCA.mldsa87.cert.example.pem").toFile()).orElseThrow();
        Assertions.assertFalse(checker.validateSignature(ek, otherKeyAnchor));
        Assertions.assertEquals(intermediate, checker.findSigner(ek, List.of(anchor, intermediate)).orElseThrow());
        Assertions.assertTrue(checker.findSigner(ek, List.of(anchor)).isEmpty());

        TrustPathResult accepted = checker.validateCertificate(ek, List.of(anchor, intermediate));
        Assertions.assertTrue(accepted.ok(), accepted.issues().toString());
        Assertions.assertEquals(List.of(ek, intermediate, anchor), accepted.path());

        TrustPathResult unsigned = checker.validateCertificate(ek, List.of(anchor));
        Assertions.assertFalse(unsigned.ok());
        Assertions.assertTrue(unsigned.issues().getFirst().contains("verifies the signature"), unsigned.issues().toString());

        X509CertificateHolder expiredLeaf = issue(intermediate, "CN=Old leaf",
                Date.from(NOW.minusSeconds(120)), Date.from(NOW.minusSeconds(60)), false);
        Assertions.assertFalse(checker.validateCertificate(expiredLeaf, List.of(anchor, intermediate)).ok());
        Assertions.assertTrue(new IssuerCertificateChecker(CLOCK, false).validateCertificate(expiredLeaf, List.of(anchor, intermediate)).ok());
    }

    @Test
    void enforcedAlgorithmListRejectsALinkButNotTheAnchorSelfSignature() throws Exception {
        X509CertificateHolder anchor = anchor();
        X509CertificateHolder intermediate = issue(anchor, "CN=Vendor Intermediate", START, END, true);
        AlgorithmPreferences ecdsaOnly = AlgorithmPreferences.parse(List.of("ES384"), null, AlgorithmPolicy.ENFORCED);

        TrustPathResult enforced = new IssuerCertificateChecker(CLOCK, true, ecdsaOnly)
                .validateTrustPathDetailed(intermediate, List.of(intermediate, anchor));
        Assertions.assertFalse(enforced.ok());
        Assertions.assertTrue(enforced.issues().stream().anyMatch(issue -> issue.contains("not in the accepted algorithm lists")),
                enforced.issues().toString());
        Assertions.assertEquals(1, enforced.algorithmFindings().size(), "the rejection is also reported as an algorithm finding");

        TrustPathResult informational = new IssuerCertificateChecker(CLOCK, true,
                ecdsaOnly.withPolicy(AlgorithmPolicy.INFORMATIONAL))
                .validateTrustPathDetailed(intermediate, List.of(intermediate, anchor));
        Assertions.assertTrue(informational.ok(), informational.issues().toString());

        // The anchor alone is accepted: its own self-signature is not checked against the list.
        Assertions.assertTrue(new IssuerCertificateChecker(CLOCK, true, ecdsaOnly)
                .validateTrustPathDetailed(anchor, List.of(anchor)).ok());
    }

    private static X509CertificateHolder anchor() {
        return EncodedObjectReader.certificate(RESOURCES.resolve("TestCA.mldsa65.cert.example.pem").toFile()).orElseThrow();
    }

    /**
     * Issues a certificate carrying the anchor's key, signed with the anchor's key, so any of them verifies the others.
     */
    private static X509CertificateHolder issue(X509CertificateHolder issuer, String subject, Date notBefore, Date notAfter,
                                               boolean ca, Extension... extensions) throws Exception {
        PrivateKeyInfo privateKey = EncodedObjectReader.privateKey(RESOURCES.resolve("TestCA.mldsa65.private.example.pem").toFile()).orElseThrow();
        AsymmetricKeyParameter key = PqcHelper.createKeyFromInfo(privateKey);
        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(issuer.getSubject(), BigInteger.valueOf(System.nanoTime()),
                notBefore, notAfter, new X500Name(subject), issuer.getSubjectPublicKeyInfo());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        for (Extension extension : extensions) {
            builder.addExtension(extension);
        }
        return builder.build(new PcBcContentSignerBuilder(ML_DSA_65, new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512)).build(key));
    }
}
