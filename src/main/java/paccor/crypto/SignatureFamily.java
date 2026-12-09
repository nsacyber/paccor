package paccor.crypto;

import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import lombok.Getter;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

/**
 * Signature schemes: what kind of key signs, whether the scheme needs a separate hash choice, and how registries name
 * the scheme itself (TPM_ALG_ID always names schemes and hashes separately; some JCA names do too). See also
 * {@link SignatureAlgorithm}.
 */
@Getter
public enum SignatureFamily {
    //          TPM_ALG_ID  scheme name    needs hash  key algorithms (ML-DSA keys are matched per parameter set)
    /**
     * ECDSA (TPM_ALG_ECDSA); the hash is chosen separately.
     */
    ECDSA(      0x0018,     null,          true,       Set.of(X9ObjectIdentifiers.id_ecPublicKey)),
    /**
     * RSASSA-PKCS1-v1_5 (TPM_ALG_RSASSA); the hash is chosen separately.
     */
    RSA_PKCS1(  0x0014,     null,          true,       Set.of(PKCSObjectIdentifiers.rsaEncryption)),
    /**
     * RSASSA-PSS (TPM_ALG_RSAPSS; RFC 4055); the hash is chosen separately.
     */
    RSA_PSS(    0x0016,     "RSASSA-PSS",  true,       Set.of(PKCSObjectIdentifiers.rsaEncryption, PKCSObjectIdentifiers.id_RSASSA_PSS)),
    /**
     * EdDSA with Ed25519 (RFC 8410).
     */
    ED25519(    null,       "EdDSA",       false,      Set.of(EdECObjectIdentifiers.id_Ed25519)),
    /**
     * ML-DSA (TPM_ALG_MLDSA; FIPS 204); the key decides the parameter set.
     */
    ML_DSA(     0x00A1,     "ML-DSA",      false,      Set.of()),
    /**
     * HashML-DSA (TPM_ALG_HASH_MLDSA; FIPS 204).
     */
    HASH_ML_DSA(0x00A2,     null,          true,       Set.of());

    private final Optional<Integer> tpmScheme;
    /**
     * The Java Security Standard Algorithm Name
     */
    private final Optional<String> schemeName;
    /**
     * True if naming only the scheme leaves the hash to be chosen; false if the key decides the rest.
     */
    private final boolean needsHash;
    private final Set<ASN1ObjectIdentifier> keyAlgorithms;

    SignatureFamily(Integer tpmScheme, String schemeName, boolean needsHash, Set<ASN1ObjectIdentifier> keyAlgorithms) {
        this.tpmScheme = Optional.ofNullable(tpmScheme);
        this.schemeName = Optional.ofNullable(schemeName);
        this.needsHash = needsHash;
        this.keyAlgorithms = keyAlgorithms;
    }

    /**
     * Finds a family by its TCG Algorithm Registry value.
     * @param value the TPM_ALG_ID, such as 0x0018 for ECDSA
     * @return the family, if paccor knows it
     */
    public static Optional<SignatureFamily> fromTpmScheme(int value) {
        return Arrays.stream(values()).filter(family -> family.tpmScheme.filter(id -> id == value).isPresent()).findFirst();
    }

    /**
     * By scheme name, ignoring case.
     * @param name the scheme name, such as {@code RSASSA-PSS}
     * @return the family, if one has that name
     */
    public static Optional<SignatureFamily> fromSchemeName(String name) {
        return Arrays.stream(values()).filter(family -> family.schemeName.filter(name::equalsIgnoreCase).isPresent()).findFirst();
    }

    /**
     * The family of a signature algorithm.
     * @param oid a signature algorithm OID
     * @return its family, if paccor supports it
     */
    public static Optional<SignatureFamily> of(ASN1ObjectIdentifier oid) {
        return SignatureAlgorithm.firstWithOid(oid).map(SignatureAlgorithm::getFamily);
    }
}
