package paccor.crypto;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import lombok.Getter;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

/**
 * The signature algorithms paccor uses. This class references their OIDs, names, lengths and registry values.
 */
@Getter
public enum SignatureAlgorithm {
    //                  profile ID              family                         OID                                                  hash                  JCA name                 key default  curve                          key (ML-DSA)                         JOSE/COSE names                COSE values
    /**
     * ECDSA on P-256 with SHA-256 (JOSE and COSE ES256, COSE ESP256).
     */
    ECDSA_P256_SHA256(  "ecdsa-p256-sha256",    SignatureFamily.ECDSA,        X9ObjectIdentifiers.ecdsa_with_SHA256,              HashAlgorithm.SHA256, "SHA256withECDSA",       true,  SECObjectIdentifiers.secp256r1, null,                                List.of("ES256", "ESP256"),   List.of(-7, -9)),
    /**
     * ECDSA on P-384 with SHA-384 (ES384, ESP384).
     */
    ECDSA_P384_SHA384(  "ecdsa-p384-sha384",    SignatureFamily.ECDSA,        X9ObjectIdentifiers.ecdsa_with_SHA384,              HashAlgorithm.SHA384, "SHA384withECDSA",       true,  SECObjectIdentifiers.secp384r1, null,                                List.of("ES384", "ESP384"),   List.of(-35, -51)),
    /**
     * ECDSA on P-521 with SHA-512 (ES512, ESP512).
     */
    ECDSA_P521_SHA512(  "ecdsa-p521-sha512",    SignatureFamily.ECDSA,        X9ObjectIdentifiers.ecdsa_with_SHA512,              HashAlgorithm.SHA512, "SHA512withECDSA",       true,  SECObjectIdentifiers.secp521r1, null,                                List.of("ES512", "ESP512"),   List.of(-36, -52)),
    /**
     * EdDSA with Ed25519 (RFC 8410; COSE Ed25519 and EdDSA).
     */
    ED25519(            "ed25519",              SignatureFamily.ED25519,      EdECObjectIdentifiers.id_Ed25519,                   null,                 "Ed25519",               true,  null,                           null,                                List.of("Ed25519"),           List.of(-8, -19)),
    /**
     * RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a 32-byte salt (PS256).
     */
    RSA_PSS_SHA256(     "rsa-pss-sha256-32",    SignatureFamily.RSA_PSS,      PKCSObjectIdentifiers.id_RSASSA_PSS,                HashAlgorithm.SHA256, "RSASSA-PSS",            false, null,                           null,                                List.of("PS256"),             List.of(-37)),
    /**
     * RSASSA-PSS with SHA-384, MGF1 with SHA-384 and a 48-byte salt (PS384).
     */
    RSA_PSS_SHA384(     "rsa-pss-sha384-48",    SignatureFamily.RSA_PSS,      PKCSObjectIdentifiers.id_RSASSA_PSS,                HashAlgorithm.SHA384, "RSASSA-PSS",            false, null,                           null,                                List.of("PS384"),             List.of(-38)),
    /**
     * RSASSA-PSS with SHA-512, MGF1 with SHA-512 and a 64-byte salt (PS512).
     */
    RSA_PSS_SHA512(     "rsa-pss-sha512-64",    SignatureFamily.RSA_PSS,      PKCSObjectIdentifiers.id_RSASSA_PSS,                HashAlgorithm.SHA512, "RSASSA-PSS",            false, null,                           null,                                List.of("PS512"),             List.of(-39)),
    /**
     * RSASSA-PKCS1-v1_5 with SHA-256 (RS256).
     */
    RSA_SHA256(         "rsa-sha256",           SignatureFamily.RSA_PKCS1,    PKCSObjectIdentifiers.sha256WithRSAEncryption,      HashAlgorithm.SHA256, "SHA256withRSA",         true,  null,                           null,                                List.of("RS256"),             List.of(-257)),
    /**
     * RSASSA-PKCS1-v1_5 with SHA-384 (RS384).
     */
    RSA_SHA384(         "rsa-sha384",           SignatureFamily.RSA_PKCS1,    PKCSObjectIdentifiers.sha384WithRSAEncryption,      HashAlgorithm.SHA384, "SHA384withRSA",         false, null,                           null,                                List.of("RS384"),             List.of(-258)),
    /**
     * RSASSA-PKCS1-v1_5 with SHA-512 (RS512).
     */
    RSA_SHA512(         "rsa-sha512",           SignatureFamily.RSA_PKCS1,    PKCSObjectIdentifiers.sha512WithRSAEncryption,      HashAlgorithm.SHA512, "SHA512withRSA",         false, null,                           null,                                List.of("RS512"),             List.of(-259)),
    /**
     * ML-DSA-44 (FIPS 204).
     */
    ML_DSA_44(          "ml-dsa-44",            SignatureFamily.ML_DSA,       NISTObjectIdentifiers.id_ml_dsa_44,                 null,                 "ML-DSA-44",             true,  null,                           NISTObjectIdentifiers.id_ml_dsa_44,  List.of("ML-DSA-44"),         List.of(-48)),
    /**
     * ML-DSA-65 (FIPS 204).
     */
    ML_DSA_65(          "ml-dsa-65",            SignatureFamily.ML_DSA,       NISTObjectIdentifiers.id_ml_dsa_65,                 null,                 "ML-DSA-65",             true,  null,                           NISTObjectIdentifiers.id_ml_dsa_65,  List.of("ML-DSA-65"),         List.of(-49)),
    /**
     * ML-DSA-87 (FIPS 204).
     */
    ML_DSA_87(          "ml-dsa-87",            SignatureFamily.ML_DSA,       NISTObjectIdentifiers.id_ml_dsa_87,                 null,                 "ML-DSA-87",             true,  null,                           NISTObjectIdentifiers.id_ml_dsa_87,  List.of("ML-DSA-87"),         List.of(-50)),
    /**
     * HashML-DSA-44 with SHA-512 (FIPS 204). Verified, not offered as a profile.
     */
    HASH_ML_DSA_44(     null,                   SignatureFamily.HASH_ML_DSA,  NISTObjectIdentifiers.id_hash_ml_dsa_44_with_sha512, HashAlgorithm.SHA512, "ML-DSA-44-with-SHA512", false, null,                          NISTObjectIdentifiers.id_ml_dsa_44,  List.of(),                    List.of()),
    /**
     * HashML-DSA-65 with SHA-512 (FIPS 204). Verified, not offered as a profile.
     */
    HASH_ML_DSA_65(     null,                   SignatureFamily.HASH_ML_DSA,  NISTObjectIdentifiers.id_hash_ml_dsa_65_with_sha512, HashAlgorithm.SHA512, "ML-DSA-65-with-SHA512", false, null,                          NISTObjectIdentifiers.id_ml_dsa_65,  List.of(),                    List.of()),
    /**
     * HashML-DSA-87 with SHA-512 (FIPS 204). Verified, not offered as a profile.
     */
    HASH_ML_DSA_87(     null,                   SignatureFamily.HASH_ML_DSA,  NISTObjectIdentifiers.id_hash_ml_dsa_87_with_sha512, HashAlgorithm.SHA512, "ML-DSA-87-with-SHA512", false, null,                          NISTObjectIdentifiers.id_ml_dsa_87,  List.of(),                    List.of()),
    /**
     * ECDSA with SHA-1, for older certificates. Not in the default lists.
     */
    ECDSA_SHA1(         null,                   SignatureFamily.ECDSA,        X9ObjectIdentifiers.ecdsa_with_SHA1,                HashAlgorithm.SHA1,   "SHA1withECDSA",         false, null,                           null,                                List.of(),                    List.of()),
    /**
     * RSASSA-PKCS1-v1_5 with SHA-1 (RS1), for older certificates. Not in the default lists.
     */
    RSA_SHA1(           null,                   SignatureFamily.RSA_PKCS1,    PKCSObjectIdentifiers.sha1WithRSAEncryption,        HashAlgorithm.SHA1,   "SHA1withRSA",           false, null,                           null,                                List.of("RS1"),               List.of(-65535));

    /**
     * The profile ID offered for new certificates.
     */
    private final Optional<String> profileId;
    private final SignatureFamily family;
    private final ASN1ObjectIdentifier oid;
    /**
     * The hash the algorithm uses, from its OID or (RSA-PSS) its parameters; empty for Ed25519 and pure ML-DSA.
     */
    private final Optional<HashAlgorithm> hash;
    private final String jcaName;
    /**
     * Chosen when no algorithm is given
     */
    private final boolean keyDefault;
    /**
     * For ECDSA, the curve this entry is for.
     */
    private final Optional<ASN1ObjectIdentifier> curve;
    /**
     * For ML-DSA and HashML-DSA, the key algorithm of the parameter set.
     */
    private final Optional<ASN1ObjectIdentifier> keyOid;
    /**
     * Algorithm names in the IANA JOSE and COSE registries.
     */
    private final List<String> registeredNames;
    private final List<Integer> coseIds;
    /**
     * The X.509 identifier: NULL parameters for PKCS#1 v1.5 (RFC 4055), RSASSA-PSS parameters, otherwise absent.
     */
    private final AlgorithmIdentifier identifier;

    SignatureAlgorithm(String profileId, SignatureFamily family, ASN1ObjectIdentifier oid, HashAlgorithm hash, String jcaName,
                       boolean keyDefault, ASN1ObjectIdentifier curve, ASN1ObjectIdentifier keyOid,
                       List<String> registeredNames, List<Integer> coseIds) {
        this.profileId = Optional.ofNullable(profileId);
        this.family = family;
        this.oid = oid;
        this.hash = Optional.ofNullable(hash);
        this.jcaName = jcaName;
        this.keyDefault = keyDefault;
        this.curve = Optional.ofNullable(curve);
        this.keyOid = Optional.ofNullable(keyOid);
        this.registeredNames = registeredNames;
        this.coseIds = coseIds;
        this.identifier = switch (family) {
            case RSA_PKCS1 -> new AlgorithmIdentifier(oid, DERNull.INSTANCE);
            case RSA_PSS -> rsaPss(hash);
            default -> new AlgorithmIdentifier(oid);
        };
    }

    /**
     * Whether this entry is offered as a profile for new certificates.
     * @return true if it has a profile ID
     */
    public boolean isProfile() {
        return profileId.isPresent();
    }

    /**
     * The names this entry is found by.
     * @return every name the entry answers to: profile ID, registered names, JCA name
     */
    public Stream<String> names() {
        return Stream.of(profileId.stream(), registeredNames.stream(), Stream.of(jcaName)).flatMap(names -> names);
    }

    /**
     * The name used in messages.
     * @return the name used in messages: the first registered name, else the JCA name
     */
    public String displayName() {
        return registeredNames.stream().findFirst().orElse(jcaName);
    }

    /**
     * RSASSA-PSS with MGF1 over the same hash, a salt as long as the hash, and trailer field 1 (RFC 4055).
     * @param hash the message and MGF1 hash
     * @return the RSASSA-PSS identifier with parameters
     */
    public static AlgorithmIdentifier rsaPss(HashAlgorithm hash) {
        AlgorithmIdentifier hashAlg = new AlgorithmIdentifier(hash.getOid(), DERNull.INSTANCE);
        AlgorithmIdentifier mgf1 = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, hashAlg);
        return new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS,
                new RSASSAPSSparams(hashAlg, mgf1, new ASN1Integer(hash.getLength()), new ASN1Integer(1)));
    }

    /**
     * Whether this entry can sign with the key: the key type must fit the family, an ML-DSA key must have this entry's
     * parameter set, an ECDSA entry's curve must be the key's curve, and an RSASSA-PSS key that restricts its
     * parameters (RFC 4055) must allow this entry's.
     * @param key a public key
     * @return true if this algorithm can be used with the key
     */
    public boolean canSignWith(SubjectPublicKeyInfo key) {
        return keyTypeFits(key)
                && curve.map(required -> required.equals(key.getAlgorithm().getParameters())).orElse(true)
                && pssKeyAllows(key, identifier);
    }

    private boolean keyTypeFits(SubjectPublicKeyInfo key) {
        ASN1ObjectIdentifier keyAlgorithm = key.getAlgorithm().getAlgorithm();
        return family.getKeyAlgorithms().contains(keyAlgorithm) || keyOid.filter(keyAlgorithm::equals).isPresent();
    }

    /**
     * An RSASSA-PSS key with parameters may only make signatures with the same hash and mask generation, and a salt at
     * least as long as the key's (RFC 4055 section 3.3). Other keys allow anything here.
     */
    static boolean pssKeyAllows(SubjectPublicKeyInfo key, AlgorithmIdentifier signature) {
        AlgorithmIdentifier keyAlgorithm = key.getAlgorithm();
        if (!PKCSObjectIdentifiers.id_RSASSA_PSS.equals(keyAlgorithm.getAlgorithm()) || keyAlgorithm.getParameters() == null) {
            return true;
        }
        if (!PKCSObjectIdentifiers.id_RSASSA_PSS.equals(signature.getAlgorithm())) {
            return false;
        }
        try {
            RSASSAPSSparams keyParams = RSASSAPSSparams.getInstance(keyAlgorithm.getParameters());
            RSASSAPSSparams sigParams = RSASSAPSSparams.getInstance(signature.getParameters());
            return AlgorithmSupport.sameAlgorithm(keyParams.getHashAlgorithm(), sigParams.getHashAlgorithm())
                    && keyParams.getMaskGenAlgorithm().equals(sigParams.getMaskGenAlgorithm())
                    && sigParams.getSaltLength().compareTo(keyParams.getSaltLength()) >= 0
                    && BigInteger.ONE.equals(sigParams.getTrailerField());
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Every entry, in catalog order.
     * @return the entries
     */
    public static Stream<SignatureAlgorithm> stream() {
        return Arrays.stream(values());
    }

    /**
     * By profile ID, registered name or JCA name, ignoring case. RSASSA-PSS's JCA name names the scheme, not an entry.
     * @param name the name
     * @return the entry, if one has that name
     */
    public static Optional<SignatureAlgorithm> fromName(String name) {
        return stream()
                .filter(algorithm -> algorithm.names()
                        .filter(candidate -> !(algorithm.family == SignatureFamily.RSA_PSS && candidate.equals(algorithm.jcaName)))
                        .anyMatch(name::equalsIgnoreCase))
                .findFirst();
    }

    /**
     * The entry whose identifier this is (RSA-PSS parameters must match; RSA NULL parameters may be absent).
     * @param algId the algorithm identifier
     * @return the entry, if one matches
     */
    public static Optional<SignatureAlgorithm> fromIdentifier(AlgorithmIdentifier algId) {
        return Optional.ofNullable(algId)
                .flatMap(id -> stream().filter(algorithm -> AlgorithmSupport.sameAlgorithm(algorithm.identifier, id)).findFirst());
    }

    /**
     * The first entry with this OID; family, JCA name and key type are the same for every entry with one OID.
     * @param oid a signature algorithm OID
     * @return the entry, if one has that OID
     */
    public static Optional<SignatureAlgorithm> firstWithOid(ASN1ObjectIdentifier oid) {
        return stream().filter(algorithm -> algorithm.oid.equals(oid)).findFirst();
    }

    /**
     * The entries of a family, in catalog order.
     * @param family the family
     * @return its entries
     */
    public static Stream<SignatureAlgorithm> ofFamily(SignatureFamily family) {
        return stream().filter(algorithm -> algorithm.family == family);
    }

    /**
     * The entries with a COSE algorithm value.
     * @param value the COSE value, such as -7 for ES256
     * @return the entries; two COSE values can name one entry (ES256 and ESP256)
     */
    public static Stream<SignatureAlgorithm> fromCoseId(int value) {
        return stream().filter(algorithm -> algorithm.coseIds.contains(value));
    }

    /**
     * The identifier for a scheme and a hash: RSASSA-PSS with that hash, or the catalog entry of the family that uses it.
     * @param family the signature scheme
     * @param hash the hash algorithm
     * @return the identifier, if paccor supports the combination
     */
    public static Optional<AlgorithmIdentifier> withHash(SignatureFamily family, HashAlgorithm hash) {
        return family == SignatureFamily.RSA_PSS
                ? Optional.of(rsaPss(hash))
                : ofFamily(family).filter(algorithm -> algorithm.hash.filter(hash::equals).isPresent())
                        .map(SignatureAlgorithm::getIdentifier).findFirst();
    }

    /**
     * The default algorithm for an issuer's key.
     * @param key an issuer's public key
     * @return the algorithm paccor uses for that key when none is given: ECDSA keys get the hash that matches their
     *         curve, and an RSASSA-PSS key with parameters gets exactly those parameters
     */
    public static Optional<AlgorithmIdentifier> defaultFor(SubjectPublicKeyInfo key) {
        AlgorithmIdentifier keyAlgorithm = key.getAlgorithm();
        if (PKCSObjectIdentifiers.id_RSASSA_PSS.equals(keyAlgorithm.getAlgorithm())) {
            return Optional.ofNullable(keyAlgorithm.getParameters())
                    .map(parameters -> new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS, parameters))
                    .or(() -> Optional.of(RSA_PSS_SHA256.identifier));
        }
        return stream()
                .filter(SignatureAlgorithm::isKeyDefault)
                .filter(algorithm -> algorithm.canSignWith(key))
                .map(SignatureAlgorithm::getIdentifier)
                .findFirst();
    }

    /**
     * Whether an algorithm identifier can be used with a key.
     * @param algId a signature algorithm, possibly with parameters paccor has no entry for (e.g. another PSS salt)
     * @param key a public key
     * @return true if signatures of that algorithm can be made with the key, under the same rules as
     *         {@link #canSignWith(SubjectPublicKeyInfo)}
     */
    public static boolean compatible(AlgorithmIdentifier algId, SubjectPublicKeyInfo key) {
        if (algId == null || key == null) {
            return false;
        }
        return fromIdentifier(algId)
                .map(algorithm -> algorithm.canSignWith(key))
                .orElseGet(() -> stream().filter(algorithm -> algorithm.oid.equals(algId.getAlgorithm()))
                        .anyMatch(algorithm -> algorithm.keyTypeFits(key) && pssKeyAllows(key, algId)));
    }
}
