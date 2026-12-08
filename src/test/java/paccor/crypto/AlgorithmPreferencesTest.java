package paccor.crypto;

import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.json.ObjectMapperFactory;
import tools.jackson.core.type.TypeReference;

class AlgorithmPreferencesTest {
    private static final AlgorithmIdentifier ES384 = new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA384);
    private static final String TPM_ECDSA = "{\"registry\": \"TPM_ALG_ID\", \"value\": 24}";
    private static final String TPM_SHA384 = "{\"registry\": \"TPM_ALG_ID\", \"value\": \"0x000C\"}";

    private static List<AlgorithmIdentifier> signatures(String entry, HashAlgorithm... hashes) {
        return AlgorithmResolver.signature(AlgorithmReference.parse(entry)).with(List.of(hashes));
    }

    private static HashAlgorithm hash(String entry) {
        return AlgorithmResolver.hash(AlgorithmReference.parse(entry)).orElseThrow();
    }

    @Test
    void defaultsHaveNoSha1() {
        AlgorithmPreferences defaults = AlgorithmPreferences.defaults(AlgorithmPolicy.ENFORCED);
        for (String name : List.of("SHA1withRSA", "SHA1withECDSA", "RS1", "SHA-1")) {
            AlgorithmIdentifier sha1 = AlgorithmResolver.signature(new AlgorithmReference.Named(name)).algorithms().stream().findFirst()
                    .orElseGet(() -> hash(name).identifier());
            Assertions.assertFalse(defaults.listed(sha1), name);
            Assertions.assertFalse(defaults.accepts(sha1), name);
        }
        Assertions.assertTrue(defaults.listed(SignatureProfiles.algIdFor("rsa-pss-sha384-48")));
        Assertions.assertEquals(AlgorithmPreferences.DEFAULT_SIGNATURE_NAMES.size(), defaults.signatureAlgorithms().size());
        Assertions.assertEquals(AlgorithmPreferences.DEFAULT_HASH_NAMES.size(), defaults.hashAlgorithms().size());
    }

    @Test
    void registeredNamesProfileIdsOidsAndAlgorithmIdsNameTheSameAlgorithm() {
        for (String entry : List.of("ecdsa-p384-sha384", "ES384", "es384", "ESP384", "SHA384withECDSA", "1.2.840.10045.4.3.3",
                "{\"registry\": \"COSE\", \"value\": -35}", "{\"registry\": 2, \"value\": -51}")) {
            Assertions.assertEquals(List.of(ES384), signatures(entry), entry);
        }
        for (String entry : List.of("SHA-384", "sha-384", "2.16.840.1.101.3.4.2.2", TPM_SHA384, "{\"registry\": \"COSE\", \"value\": -43}")) {
            Assertions.assertEquals(HashAlgorithm.SHA384, hash(entry), entry);
        }
        Assertions.assertEquals(List.of(SignatureProfiles.algIdFor("rsa-pss-sha512-64")), signatures("PS512"));
        Assertions.assertEquals(List.of(new AlgorithmIdentifier(NISTObjectIdentifiers.id_ml_dsa_65)), signatures("ML-DSA-65"));
        Assertions.assertEquals(3, signatures("ML-DSA").size(), "the scheme name leaves the parameter set to the key");
        Assertions.assertEquals(3, signatures("{\"registry\": \"TPM_ALG_ID\", \"value\": 161}").size());
    }

    @Test
    void schemesCombineWithHashes() {
        Assertions.assertTrue(signatures(TPM_ECDSA).isEmpty(), "a scheme with no hash names nothing");
        Assertions.assertEquals(List.of(ES384, new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA512)),
                signatures(TPM_ECDSA, HashAlgorithm.SHA384, HashAlgorithm.SHA512));
        Assertions.assertEquals(List.of(SignatureAlgorithm.rsaPss(HashAlgorithm.SHA384)), signatures("RSASSA-PSS", HashAlgorithm.SHA384));
        Assertions.assertEquals(List.of(SignatureAlgorithm.rsaPss(HashAlgorithm.SHA3_256)),
                signatures(PKCSObjectIdentifiers.id_RSASSA_PSS.getId(), HashAlgorithm.SHA3_256));
    }

    @Test
    void invalidAlgorithmIdsAreRejected() {
        Assertions.assertThrows(IllegalArgumentException.class, () -> AlgorithmReference.parse("{\"registry\": \"NOPE\", \"value\": 1}"));
        Assertions.assertThrows(IllegalArgumentException.class, () -> AlgorithmReference.parse("{\"registry\": \"COSE\", \"value\": \"x\"}"));
        Assertions.assertThrows(IllegalArgumentException.class, () -> AlgorithmReference.parse("{\"registry\": \"COSE\", \"value\": -7, \"hash\": 1}"));
        Assertions.assertTrue(AlgorithmResolver.signature(AlgorithmReference.parse("{\"registry\": \"TCG_DICE\", \"value\": 1}")).isEmpty());
        Assertions.assertTrue(AlgorithmResolver.signature(AlgorithmReference.parse("no-such-algorithm")).isEmpty());
    }

    @Test
    void listsResolveSchemesAgainstTheHashListAndSkipUnknownEntries() {
        AlgorithmPreferences preferences = AlgorithmPreferences.parse(List.of(TPM_ECDSA, "nonsense", "ML-DSA-65"), List.of(TPM_SHA384),
                AlgorithmPolicy.ENFORCED);
        Assertions.assertEquals(List.of(ES384, new AlgorithmIdentifier(NISTObjectIdentifiers.id_ml_dsa_65)), preferences.signatureAlgorithms());
        Assertions.assertEquals(List.of(HashAlgorithm.SHA384), preferences.hashAlgorithms());
        Assertions.assertThrows(IllegalArgumentException.class,
                () -> AlgorithmPreferences.parse(List.of("nonsense"), null, AlgorithmPolicy.ENFORCED));
        Assertions.assertEquals(AlgorithmPreferences.defaults(AlgorithmPolicy.INFORMATIONAL), AlgorithmPreferences.parse(List.of(), null, null));
    }

    @Test
    void aSignatureIsAcceptedOnlyWhenItsHashIsAccepted() {
        AlgorithmPreferences sha384Only = AlgorithmPreferences.parse(List.of("ES256", "ES384", "ML-DSA-65"), List.of("SHA-384"), AlgorithmPolicy.ENFORCED);
        Assertions.assertTrue(sha384Only.listed(ES384));
        Assertions.assertFalse(sha384Only.listed(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256)), "SHA-256 is not accepted");
        Assertions.assertTrue(sha384Only.listed(new AlgorithmIdentifier(NISTObjectIdentifiers.id_ml_dsa_65)), "ML-DSA uses no separate hash");
        Assertions.assertTrue(sha384Only.listed(HashAlgorithm.SHA384.identifier()));
        Assertions.assertFalse(sha384Only.listed(HashAlgorithm.SHA256.identifier()));
    }

    @Test
    void rsaParametersMayBeNullOrAbsent() {
        AlgorithmPreferences preferences = AlgorithmPreferences.parse(List.of("RS256"), null, AlgorithmPolicy.ENFORCED);
        Assertions.assertTrue(preferences.listed(new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption)));
        Assertions.assertTrue(preferences.listed(SignatureProfiles.algIdFor("rsa-sha256")));
    }

    @Test
    void policyDecidesWhetherAFindingRejects() {
        AlgorithmIdentifier sha1 = new AlgorithmIdentifier(PKCSObjectIdentifiers.sha1WithRSAEncryption);
        AlgorithmPreferences informational = AlgorithmPreferences.defaults(AlgorithmPolicy.INFORMATIONAL);

        Assertions.assertTrue(informational.check(sha1, "x").orElseThrow().endsWith("(not enforced)."));
        Assertions.assertTrue(informational.check(sha1, "x").orElseThrow().contains("RS1"));
        Assertions.assertTrue(informational.accepts(sha1));
        Assertions.assertFalse(informational.withPolicy(AlgorithmPolicy.ENFORCED).accepts(sha1));
        Assertions.assertTrue(informational.withPolicy(AlgorithmPolicy.IGNORED).check(sha1, "x").isEmpty());
    }

    @Test
    void preferredForRespectsTheCurve() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", new BouncyCastleProvider());
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        SubjectPublicKeyInfo p256 = SubjectPublicKeyInfo.getInstance(generator.generateKeyPair().getPublic().getEncoded());
        AlgorithmPreferences preferences = AlgorithmPreferences.parse(List.of("ML-DSA-65", "RS256", "ES384", "ES256"), null, AlgorithmPolicy.ENFORCED);

        Assertions.assertEquals(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256), preferences.preferredFor(p256).orElseThrow(),
                "ES384 is for P-384 keys");
        Assertions.assertTrue(AlgorithmPreferences.parse(List.of("ES384"), null, AlgorithmPolicy.ENFORCED).preferredFor(p256).isEmpty());
    }

    @Test
    void jsonEntriesAreNamesOrAlgorithmIds() {
        String json = "[\"ML-DSA-65\", {\"registry\": \"COSE\", \"value\": -35}, {\"registry\": 1, \"value\": \"0x000D\"}]";
        List<AlgorithmReference> references = ObjectMapperFactory.get().readValue(json, new TypeReference<List<AlgorithmReference>>() {});

        Assertions.assertEquals(List.of(
                new AlgorithmReference.Named("ML-DSA-65"),
                new AlgorithmReference.Registered(AlgorithmRegistry.COSE, -35),
                new AlgorithmReference.Registered(AlgorithmRegistry.TPM_ALG_ID, 0x000D)), references);
        Assertions.assertEquals(references.get(1), AlgorithmReference.parse(references.get(1).toString()), "the text form is the JSON form");
    }

    @Test
    void describeUsesRegisteredNames() {
        Assertions.assertEquals("ES384", AlgorithmPreferences.describe(ES384));
        Assertions.assertEquals("RS1", AlgorithmPreferences.describe(new AlgorithmIdentifier(PKCSObjectIdentifiers.sha1WithRSAEncryption)));
        Assertions.assertEquals("RSASSA-PSS with SHA3-256", AlgorithmPreferences.describe(SignatureAlgorithm.rsaPss(HashAlgorithm.SHA3_256)));
    }
}
