package paccor.crypto;

import java.io.File;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.io.EncodedObjectReader;

public class SignatureProfilesTest {
    private static final BouncyCastleProvider BC = new BouncyCastleProvider();

    private static X509CertificateHolder cert(String name) {
        return EncodedObjectReader.certificate(new File("src/test/resources/" + name)).orElseThrow();
    }

    @Test
    void onlyPkcs1AlgorithmsGetNullParameters() {
        Assertions.assertEquals(DERNull.INSTANCE, SignatureProfiles.resolve("rsa-sha256", null, null).getParameters());
        Assertions.assertNull(SignatureProfiles.resolve("ecdsa-p384-sha384", null, null).getParameters());
        Assertions.assertNull(SignatureProfiles.resolve("ed25519", null, null).getParameters());
        Assertions.assertNull(SignatureProfiles.resolve("ml-dsa-65", null, null).getParameters());
        Assertions.assertNotNull(SignatureProfiles.resolve("rsa-pss-sha384-48", null, null).getParameters());
    }

    @Test
    void infersFromTheIssuerKey() {
        Assertions.assertEquals(new AlgorithmIdentifier(NISTObjectIdentifiers.id_ml_dsa_65),
                SignatureProfiles.inferAlgIdFromIssuer(cert("TestCA.mldsa65.cert.example.pem")));
        Assertions.assertEquals(new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE),
                SignatureProfiles.inferAlgIdFromIssuer(cert("TestCA.cert.example.pem")));
    }

    @Test
    void ecdsaHashFollowsTheCurve() throws Exception {
        Assertions.assertEquals(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA384),
                SignatureProfiles.inferAlgIdFromIssuer(selfSignedEc("secp384r1")));
        Assertions.assertEquals(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256),
                SignatureProfiles.inferAlgIdFromIssuer(selfSignedEc("secp256r1")));
    }

    @Test
    void unsupportedCurveIsAnError() throws Exception {
        X509CertificateHolder issuer = selfSignedEc("secp256k1");
        Assertions.assertThrows(IllegalArgumentException.class, () -> SignatureProfiles.inferAlgIdFromIssuer(issuer));
    }

    private static AlgorithmReference ref(String text) {
        return AlgorithmReference.parse(text);
    }

    private static AlgorithmIdentifier choose(String signature, String hash, X509CertificateHolder issuer, AlgorithmPreferences prefs) {
        return SignatureProfiles.choose(signature == null ? null : ref(signature), hash == null ? null : ref(hash), issuer, null, prefs);
    }

    private static final AlgorithmIdentifier ES256 = new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256);
    private static final AlgorithmIdentifier ES384 = new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA384);

    @Test
    void issuerDefaultOutsideTheListGivesWayToTheFirstAcceptedAlgorithmTheKeyCanUse() throws Exception {
        X509CertificateHolder p384 = selfSignedEc("secp384r1");
        X509CertificateHolder p256 = selfSignedEc("secp256r1");
        AlgorithmPreferences defaults = AlgorithmPreferences.defaults(AlgorithmPolicy.ENFORCED);

        Assertions.assertEquals(ES256, choose(null, null, p256, defaults));
        Assertions.assertEquals(ES384, choose(null, null, p384, defaults));
        AlgorithmPreferences rsaOnly = AlgorithmPreferences.parse(List.of("RS256"), null, AlgorithmPolicy.ENFORCED);
        Assertions.assertThrows(IllegalArgumentException.class, () -> choose(null, null, p256, rsaOnly));
        Assertions.assertEquals(ES256, choose(null, null, p256, rsaOnly.withPolicy(AlgorithmPolicy.INFORMATIONAL)));
        AlgorithmPreferences p384Only = AlgorithmPreferences.parse(List.of("ML-DSA-65", "ES384"), null, AlgorithmPolicy.ENFORCED);
        Assertions.assertThrows(IllegalArgumentException.class, () -> choose(null, null, p256, p384Only),
                "ES384 is for P-384 keys, so a P-256 issuer has no accepted algorithm");
    }

    @Test
    void theAlgorithmMustSuitTheIssuerKey() throws Exception {
        X509CertificateHolder p256 = selfSignedEc("secp256r1");
        X509CertificateHolder mlDsa65 = cert("TestCA.mldsa65.cert.example.pem");
        AlgorithmPreferences defaults = AlgorithmPreferences.defaults(AlgorithmPolicy.ENFORCED);

        Assertions.assertThrows(IllegalArgumentException.class, () -> choose("rsa-sha256", null, p256, defaults), "RSA with an EC key");
        Assertions.assertThrows(IllegalArgumentException.class, () -> choose("ES384", null, p256, defaults), "P-384 algorithm, P-256 key");
        Assertions.assertThrows(IllegalArgumentException.class, () -> choose("ML-DSA-87", null, mlDsa65, defaults), "parameter set");
        Assertions.assertEquals(new AlgorithmIdentifier(NISTObjectIdentifiers.id_ml_dsa_65), choose("ML-DSA", null, mlDsa65, defaults),
                "the key picks the ML-DSA parameter set");
        Assertions.assertThrows(IllegalArgumentException.class, () -> choose("ML-DSA", null, null, defaults), "ambiguous without a key");
    }

    @Test
    void aSchemeTakesItsHashFromTheHashChoiceOrTheKey() throws Exception {
        X509CertificateHolder p384 = selfSignedEc("secp384r1");
        X509CertificateHolder rsa = cert("TestCA.cert.example.pem");
        AlgorithmPreferences defaults = AlgorithmPreferences.defaults(AlgorithmPolicy.ENFORCED);
        String tpmEcdsa = "{\"registry\": \"TPM_ALG_ID\", \"value\": 24}";
        String tpmSha384 = "{\"registry\": \"TPM_ALG_ID\", \"value\": 12}";

        Assertions.assertEquals(ES384, choose(tpmEcdsa, tpmSha384, null, defaults));
        Assertions.assertEquals(ES384, choose(tpmEcdsa, null, p384, defaults), "the curve decides the hash");
        Assertions.assertThrows(IllegalArgumentException.class, () -> choose(tpmEcdsa, null, null, defaults), "no hash and no key");
        Assertions.assertEquals(SignatureAlgorithm.rsaPss(HashAlgorithm.SHA384), choose("RSASSA-PSS", "SHA-384", rsa, defaults));
        Assertions.assertEquals(SignatureProfiles.algIdFor("rsa-sha384"), choose(null, "SHA-384", rsa, defaults),
                "a hash alone keeps the issuer key's default scheme");
        Assertions.assertThrows(IllegalArgumentException.class, () -> choose("ES256", "SHA-384", null, defaults), "the hash must agree");
        Assertions.assertThrows(IllegalArgumentException.class, () -> choose(null, "SHA-512", p384, defaults),
                "for ECDSA the hash follows the curve");
    }

    @Test
    void namedAlgorithmAndRecordedAlgorithmMustBeAcceptedWhenEnforced() {
        AlgorithmPreferences mlDsaOnly = AlgorithmPreferences.parse(List.of("ML-DSA-65"), null, AlgorithmPolicy.ENFORCED);
        Assertions.assertThrows(IllegalArgumentException.class, () -> SignatureProfiles.resolve("rsa-sha256", null, null, mlDsaOnly));
        Assertions.assertNotNull(SignatureProfiles.resolve("rsa-sha256", null, null, mlDsaOnly.withPolicy(AlgorithmPolicy.INFORMATIONAL)));

        AlgorithmIdentifier sha1 = new AlgorithmIdentifier(PKCSObjectIdentifiers.sha1WithRSAEncryption, DERNull.INSTANCE);
        Assertions.assertThrows(IllegalArgumentException.class, () -> SignatureProfiles.resolve(null, null, sha1, null),
                "SHA-1 is not in the default lists, which are enforced when no preferences are given");
        Assertions.assertEquals(sha1, SignatureProfiles.resolve(null, null, sha1),
                "the three-argument form does not consult the lists");
    }

    @Test
    void anRsassaPssKeyGetsTheParametersItAllows() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSASSA-PSS", BC);
        kpg.initialize(2048);
        SubjectPublicKeyInfo unrestricted =
                SubjectPublicKeyInfo.getInstance(kpg.generateKeyPair().getPublic().getEncoded());
        AlgorithmIdentifier pss384 = SignatureAlgorithm.rsaPss(HashAlgorithm.SHA384);
        SubjectPublicKeyInfo restricted = new SubjectPublicKeyInfo(
                pss384, unrestricted.getPublicKeyData().getBytes());

        Assertions.assertTrue(SignatureAlgorithm.compatible(pss384, restricted));
        Assertions.assertFalse(SignatureAlgorithm.compatible(SignatureAlgorithm.rsaPss(HashAlgorithm.SHA256), restricted));
        Assertions.assertFalse(SignatureAlgorithm.compatible(SignatureProfiles.algIdFor("rsa-sha384"), restricted), "PKCS#1 v1.5 with a PSS key");
        Assertions.assertEquals(pss384, SignatureAlgorithm.defaultFor(restricted).orElseThrow());
    }

    private static X509CertificateHolder selfSignedEc(String curve) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", BC);
        kpg.initialize(new ECGenParameterSpec(curve));
        KeyPair kp = kpg.generateKeyPair();
        X500Name name = new X500Name("CN=EC test issuer");
        Date now = new Date();
        return new JcaX509v3CertificateBuilder(name, BigInteger.ONE, now, new Date(now.getTime() + 86_400_000L), name, kp.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider(BC).build(kp.getPrivate()));
    }
}
