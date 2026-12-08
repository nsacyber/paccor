package paccor.crypto;

import java.security.Signature;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

/**
 * These checks keep the algorithm catalogs consistent.
 */
class AlgorithmCatalogTest {
    private static final BouncyCastleProvider BC = new BouncyCastleProvider();

    @Test
    void everyNameIdentifiesExactlyOneThing() {
        Map<String, Object> owners = new HashMap<>();
        for (SignatureAlgorithm algorithm : SignatureAlgorithm.values()) {
            algorithm.names()
                    .filter(name -> !(algorithm.getFamily() == SignatureFamily.RSA_PSS && name.equals(algorithm.getJcaName())))
                    .forEach(name -> claim(owners, name, algorithm));
        }
        for (SignatureFamily family : SignatureFamily.values()) {
            family.getSchemeName().ifPresent(name -> claim(owners, name, family));
        }
        for (HashAlgorithm hash : HashAlgorithm.values()) {
            claim(owners, hash.getJcaName(), hash);
        }
    }

    private static void claim(Map<String, Object> owners, String name, Object owner) {
        Object previous = owners.putIfAbsent(name.toLowerCase(Locale.ROOT), owner);
        Assertions.assertTrue(previous == null || previous == owner, name + " names both " + previous + " and " + owner);
    }

    @Test
    void namesResolveBackToTheirEntry() {
        for (SignatureAlgorithm algorithm : SignatureAlgorithm.values()) {
            algorithm.names()
                    .filter(name -> !(algorithm.getFamily() == SignatureFamily.RSA_PSS && name.equals(algorithm.getJcaName())))
                    .forEach(name -> Assertions.assertEquals(List.of(algorithm.getIdentifier()),
                            AlgorithmResolver.signature(new AlgorithmReference.Named(name)).algorithms(), name));
            Assertions.assertEquals(algorithm, SignatureAlgorithm.fromIdentifier(algorithm.getIdentifier()).orElseThrow());
            Assertions.assertEquals(algorithm.displayName(), AlgorithmPreferences.describe(algorithm.getIdentifier()));
        }
        for (HashAlgorithm hash : HashAlgorithm.values()) {
            Assertions.assertEquals(hash, AlgorithmResolver.hash(new AlgorithmReference.Named(hash.getJcaName().toLowerCase(Locale.ROOT))).orElseThrow());
        }
    }

    @Test
    void everyJcaNameIsAvailable() throws Exception {
        for (SignatureAlgorithm algorithm : SignatureAlgorithm.values()) {
            Assertions.assertNotNull(Signature.getInstance(algorithm.getJcaName(), BC), algorithm.name());
        }
        for (HashAlgorithm hash : HashAlgorithm.values()) {
            Assertions.assertEquals(hash.getLength(), hash.digest(new byte[0]).length, hash.name());
        }
    }

    @Test
    void hashesAgreeWithTheSignatureIdentifiers() {
        for (SignatureAlgorithm algorithm : SignatureAlgorithm.values()) {
            Assertions.assertEquals(algorithm.getHash().map(HashAlgorithm::getOid),
                    AlgorithmSupport.signatureHashOid(algorithm.getIdentifier()), algorithm.name());
        }
    }

    @Test
    void profilesAreTheProfileEntriesInCatalogOrder() {
        Assertions.assertEquals(
                Arrays.stream(SignatureAlgorithm.values()).filter(SignatureAlgorithm::isProfile).map(algorithm -> algorithm.getProfileId().orElseThrow()).toList(),
                List.copyOf(SignatureProfiles.profiles().keySet()));
        Assertions.assertTrue(SignatureProfiles.profiles().values().stream().noneMatch(algId ->
                AlgorithmSupport.signatureHashOid(algId).filter(HashAlgorithm.SHA1.getOid()::equals).isPresent()),
                "SHA-1 is not offered for new certificates");
    }

    @Test
    void registryValuesAreUnique() {
        Set<Integer> cose = new HashSet<>();
        SignatureAlgorithm.stream().flatMap(algorithm -> algorithm.getCoseIds().stream())
                .forEach(id -> Assertions.assertTrue(cose.add(id), "COSE " + id));
        Arrays.stream(HashAlgorithm.values()).flatMap(hash -> hash.getCoseId().stream())
                .forEach(id -> Assertions.assertTrue(cose.add(id), "COSE " + id));
        Set<Integer> tpm = new HashSet<>();
        Arrays.stream(HashAlgorithm.values()).flatMap(hash -> hash.getTpmAlgId().stream())
                .forEach(id -> Assertions.assertTrue(tpm.add(id), "TPM " + id));
        Arrays.stream(SignatureFamily.values()).flatMap(family -> family.getTpmScheme().stream())
                .forEach(id -> Assertions.assertTrue(tpm.add(id), "TPM " + id));
    }
}
