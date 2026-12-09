package paccor.crypto;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.Optional;
import lombok.Getter;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

/**
 * The hash algorithms paccor uses. This class references their OIDs, names, lengths and registry values.
 */
@Getter
public enum HashAlgorithm {
    //          OID                                  name            bytes  TPM_ALG_ID  COSE  MGF1
    /**
     * SHA-1 (FIPS 180-4). Not in the default lists.
     */
    SHA1(OIWObjectIdentifiers.idSHA1,               "SHA-1",        20,    0x0004,     -14,  MGF1ParameterSpec.SHA1),
    /**
     * SHA-224 (FIPS 180-4).
     */
    SHA224(NISTObjectIdentifiers.id_sha224,         "SHA-224",      28,    null,       null, MGF1ParameterSpec.SHA224),
    /**
     * SHA-256 (FIPS 180-4).
     */
    SHA256(NISTObjectIdentifiers.id_sha256,         "SHA-256",      32,    0x000B,     -16,  MGF1ParameterSpec.SHA256),
    /**
     * SHA-384 (FIPS 180-4).
     */
    SHA384(NISTObjectIdentifiers.id_sha384,         "SHA-384",      48,    0x000C,     -43,  MGF1ParameterSpec.SHA384),
    /**
     * SHA-512 (FIPS 180-4).
     */
    SHA512(NISTObjectIdentifiers.id_sha512,         "SHA-512",      64,    0x000D,     -44,  MGF1ParameterSpec.SHA512),
    /**
     * SHA-512/224 (FIPS 180-4).
     */
    SHA512_224(NISTObjectIdentifiers.id_sha512_224, "SHA-512/224",  28,    null,       null, MGF1ParameterSpec.SHA512_224),
    /**
     * SHA-512/256 (FIPS 180-4).
     */
    SHA512_256(NISTObjectIdentifiers.id_sha512_256, "SHA-512/256",  32,    null,       null, MGF1ParameterSpec.SHA512_256),
    /**
     * SHA3-224 (FIPS 202).
     */
    SHA3_224(NISTObjectIdentifiers.id_sha3_224,     "SHA3-224",     28,    null,       null, MGF1ParameterSpec.SHA3_224),
    /**
     * SHA3-256 (FIPS 202).
     */
    SHA3_256(NISTObjectIdentifiers.id_sha3_256,     "SHA3-256",     32,    0x0027,     null, MGF1ParameterSpec.SHA3_256),
    /**
     * SHA3-384 (FIPS 202).
     */
    SHA3_384(NISTObjectIdentifiers.id_sha3_384,     "SHA3-384",     48,    0x0028,     null, MGF1ParameterSpec.SHA3_384),
    /**
     * SHA3-512 (FIPS 202).
     */
    SHA3_512(NISTObjectIdentifiers.id_sha3_512,     "SHA3-512",     64,    0x0029,     null, MGF1ParameterSpec.SHA3_512);

    private final ASN1ObjectIdentifier oid;
    /**
     * Java Security Standard Algorithm Name, the IANA textual and COSE name.
     */
    private final String jcaName;
    /**
     * Digest length in bytes; also the RSA-PSS salt length paccor uses with this hash.
     */
    private final int length;
    private final Optional<Integer> tpmAlgId;
    private final Optional<Integer> coseId;
    private final MGF1ParameterSpec mgf1;

    HashAlgorithm(ASN1ObjectIdentifier oid, String jcaName, int length, Integer tpmAlgId, Integer coseId,
                  MGF1ParameterSpec mgf1) {
        this.oid = oid;
        this.jcaName = jcaName;
        this.length = length;
        this.tpmAlgId = Optional.ofNullable(tpmAlgId);
        this.coseId = Optional.ofNullable(coseId);
        this.mgf1 = mgf1;
    }

    /**
     * The algorithm identifier.
     * @return the identifier with absent parameters, as RFC 5754 prefers
     */
    public AlgorithmIdentifier identifier() {
        return new AlgorithmIdentifier(oid);
    }

    /**
     * Hashes bytes.
     * @param data the bytes to hash
     * @return the digest
     */
    public byte[] digest(byte[] data) {
        try {
            return MessageDigest.getInstance(jcaName).digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("The JCA provider has no " + jcaName, e);
        }
    }

    /**
     * Finds a hash by OID.
     * @param oid the OID
     * @return the hash, if paccor knows it
     */
    public static Optional<HashAlgorithm> fromOid(ASN1ObjectIdentifier oid) {
        return Arrays.stream(values()).filter(hash -> hash.oid.equals(oid)).findFirst();
    }

    /**
     * Finds a hash by its exact JCA name.
     * @param jcaName the name, such as {@code SHA-384}
     * @return the hash, if paccor knows it
     */
    public static Optional<HashAlgorithm> fromJcaName(String jcaName) {
        return Arrays.stream(values()).filter(hash -> hash.jcaName.equals(jcaName)).findFirst();
    }

    /**
     * Finds a hash by name, ignoring case; the JCA names are also the IANA textual and COSE names.
     * @param name the name, such as {@code sha-384}
     * @return the hash, if paccor knows it
     */
    public static Optional<HashAlgorithm> fromName(String name) {
        return Arrays.stream(values()).filter(hash -> hash.jcaName.equalsIgnoreCase(name)).findFirst();
    }

    /**
     * Finds a hash by its TCG Algorithm Registry value.
     * @param value the TPM_ALG_ID, such as 0x000C for SHA-384
     * @return the hash, if paccor knows it
     */
    public static Optional<HashAlgorithm> fromTpmAlgId(int value) {
        return Arrays.stream(values()).filter(hash -> hash.tpmAlgId.filter(id -> id == value).isPresent()).findFirst();
    }

    /**
     * Finds a hash by its COSE algorithm value.
     * @param value the COSE value, such as -43 for SHA-384
     * @return the hash, if paccor knows it
     */
    public static Optional<HashAlgorithm> fromCoseId(int value) {
        return Arrays.stream(values()).filter(hash -> hash.coseId.filter(id -> id == value).isPresent()).findFirst();
    }
}
