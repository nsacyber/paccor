package paccor.crypto;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import lombok.NonNull;
import lombok.extern.java.Log;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

/**
 * Accepted signature and hash algorithms, each an ordered list, and how they are applied.
 * <p>
 * Entries paccor cannot resolve are skipped with a warning. A list that resolves to nothing is an error.
 *
 * @param signatureAlgorithms accepted signature algorithms in priority order
 * @param hashAlgorithms accepted hash algorithms in priority order
 * @param policy how the lists are applied; INFORMATIONAL when null
 */
@Log
public record AlgorithmPreferences(List<AlgorithmIdentifier> signatureAlgorithms, List<HashAlgorithm> hashAlgorithms,
                                   AlgorithmPolicy policy) {
    /**
     * Ordered list of default signature algorithms.
     */
    private static final List<SignatureAlgorithm> DEFAULT_SIGNATURES = List.of(
            SignatureAlgorithm.ML_DSA_87, SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_44,
            SignatureAlgorithm.HASH_ML_DSA_87, SignatureAlgorithm.HASH_ML_DSA_65, SignatureAlgorithm.HASH_ML_DSA_44,
            SignatureAlgorithm.ECDSA_P521_SHA512, SignatureAlgorithm.ECDSA_P384_SHA384, SignatureAlgorithm.ECDSA_P256_SHA256,
            SignatureAlgorithm.ED25519,
            SignatureAlgorithm.RSA_PSS_SHA512, SignatureAlgorithm.RSA_PSS_SHA384, SignatureAlgorithm.RSA_PSS_SHA256,
            SignatureAlgorithm.RSA_SHA512, SignatureAlgorithm.RSA_SHA384, SignatureAlgorithm.RSA_SHA256);

    /**
     * Ordered list of default hash algorithms.
     */
    private static final List<HashAlgorithm> DEFAULT_HASHES = List.of(
            HashAlgorithm.SHA384, HashAlgorithm.SHA512, HashAlgorithm.SHA3_384, HashAlgorithm.SHA3_512,
            HashAlgorithm.SHA256, HashAlgorithm.SHA3_256);

    /**
     * The default signature list, by name, highest priority first.
     */
    public static final List<String> DEFAULT_SIGNATURE_NAMES = DEFAULT_SIGNATURES.stream().map(SignatureAlgorithm::displayName).toList();

    /**
     * The default hash list, by name, highest priority first.
     */
    public static final List<String> DEFAULT_HASH_NAMES = DEFAULT_HASHES.stream().map(HashAlgorithm::getJcaName).toList();

    /**
     * Copies the lists and fills in the default policy. Unless the policy is IGNORED, neither list may be empty.
     */
    public AlgorithmPreferences {
        signatureAlgorithms = List.copyOf(Objects.requireNonNull(signatureAlgorithms, "signatureAlgorithms"));
        hashAlgorithms = List.copyOf(Objects.requireNonNull(hashAlgorithms, "hashAlgorithms"));
        policy = AlgorithmPolicy.orDefault(policy, AlgorithmPolicy.INFORMATIONAL);
        if (policy != AlgorithmPolicy.IGNORED && (signatureAlgorithms.isEmpty() || hashAlgorithms.isEmpty())) {
            throw new IllegalArgumentException("The accepted signature and hash algorithm lists must not be empty.");
        }
    }

    /**
     * paccor's default lists: no SHA-1, and no algorithm weaker than the hashes listed.
     * @param policy how the default lists are applied
     * @return the defaults
     */
    public static AlgorithmPreferences defaults(AlgorithmPolicy policy) {
        return new AlgorithmPreferences(DEFAULT_SIGNATURES.stream().map(SignatureAlgorithm::getIdentifier).toList(), DEFAULT_HASHES, policy);
    }

    /**
     * Resolves references into the accepted lists. Entries paccor cannot resolve are skipped with a warning.
     * @param signatures accepted signature algorithms in priority order; null or empty for the default list
     * @param hashes accepted hash algorithms in priority order; null or empty for the default list
     * @param policy how the lists are applied
     * @return the resolved preferences
     * @throws IllegalArgumentException if a given list resolves to nothing
     */
    public static AlgorithmPreferences of(List<AlgorithmReference> signatures, List<AlgorithmReference> hashes, AlgorithmPolicy policy) {
        List<HashAlgorithm> hashList = hashes == null || hashes.isEmpty() ? DEFAULT_HASHES : resolveHashes(hashes);
        List<AlgorithmIdentifier> signatureList = signatures == null || signatures.isEmpty()
                ? DEFAULT_SIGNATURES.stream().map(SignatureAlgorithm::getIdentifier).toList()
                : resolveSignatures(signatures, hashList);
        return new AlgorithmPreferences(signatureList, hashList, policy);
    }

    /**
     * The command-line form of {@link #of}: each entry is a name, a dotted OID, or an AlgorithmId JSON object.
     * @param signatures accepted signature algorithms in priority order; null or empty for the default list
     * @param hashes accepted hash algorithms in priority order; null or empty for the default list
     * @param policy how the lists are applied
     * @return the resolved preferences
     */
    public static AlgorithmPreferences parse(List<String> signatures, List<String> hashes, AlgorithmPolicy policy) {
        return of(references(signatures), references(hashes), policy);
    }

    private static List<AlgorithmReference> references(List<String> entries) {
        return Optional.ofNullable(entries).orElse(List.of()).stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(Predicate.not(String::isEmpty))
                .map(AlgorithmReference::parse)
                .toList();
    }

    private static List<HashAlgorithm> resolveHashes(List<AlgorithmReference> references) {
        List<HashAlgorithm> resolved = references.stream()
                .flatMap(reference -> {
                    Optional<HashAlgorithm> hash = AlgorithmResolver.hash(reference);
                    if (hash.isEmpty()) {
                        log.warning("Hash algorithm " + reference + " is not known to paccor and was skipped.");
                    }
                    return hash.stream();
                })
                .distinct()
                .toList();
        if (resolved.isEmpty()) {
            throw new IllegalArgumentException("No entry of the accepted hash algorithm list could be resolved: " + references);
        }
        return resolved;
    }

    private static List<AlgorithmIdentifier> resolveSignatures(List<AlgorithmReference> references, List<HashAlgorithm> hashes) {
        List<AlgorithmIdentifier> resolved = references.stream()
                .flatMap(reference -> {
                    List<AlgorithmIdentifier> algorithms = AlgorithmResolver.signature(reference).with(hashes);
                    if (algorithms.isEmpty()) {
                        log.warning("Signature algorithm " + reference + " is not known to paccor, or none of its hashes is"
                                + " accepted; it was skipped.");
                    }
                    return algorithms.stream();
                })
                .distinct()
                .toList();
        if (resolved.isEmpty()) {
            throw new IllegalArgumentException("No entry of the accepted signature algorithm list could be resolved: " + references);
        }
        return resolved;
    }

    /**
     * The same lists with another policy.
     * @param other the policy
     * @return the same lists under another policy
     */
    public AlgorithmPreferences withPolicy(AlgorithmPolicy other) {
        return new AlgorithmPreferences(signatureAlgorithms, hashAlgorithms, other);
    }

    /**
     * Whether the lists accept an algorithm.
     * @param algId a signature or hash algorithm
     * @return true if it is accepted by the lists, whatever the policy: a hash must be in the hash list; a signature
     *         algorithm must be in the signature list and its hash, if any, in the hash list.
     */
    public boolean listed(AlgorithmIdentifier algId) {
        if (algId == null) {
            return false;
        }
        return HashAlgorithm.fromOid(algId.getAlgorithm())
                    .map(hashAlgorithms::contains)
                    .orElseGet(() ->
                            signatureAlgorithms.stream()
                                    .anyMatch(candidate -> AlgorithmSupport.sameAlgorithm(candidate, algId))
                            && AlgorithmSupport.signatureHashOid(algId)
                                    .map(oid ->
                                            HashAlgorithm.fromOid(oid)
                                                    .filter(hashAlgorithms::contains)
                                                    .isPresent())
                                    .orElse(true)
                    );
    }

    /**
     * Whether an algorithm is acceptable under the policy.
     * @param algId an algorithm
     * @return false only when the policy is ENFORCED and the algorithm is not accepted by the lists
     */
    public boolean accepts(AlgorithmIdentifier algId) {
        return policy != AlgorithmPolicy.ENFORCED || listed(algId);
    }

    /**
     * Checks an algorithm and describes the problem, if there is one.
     * @param algId the algorithm to check
     * @param subject what uses it, for the message (e.g. "The platform certificate signature")
     * @return a finding when the algorithm is not accepted by the lists and the policy is not IGNORED
     */
    public Optional<String> check(AlgorithmIdentifier algId, String subject) {
        if (policy == AlgorithmPolicy.IGNORED || listed(algId)) {
            return Optional.empty();
        }
        return Optional.of(subject + " uses " + describe(algId) + ", which is not in the accepted algorithm lists"
                + (policy == AlgorithmPolicy.ENFORCED ? "." : " (not enforced)."));
    }

    /**
     * The algorithm to sign with when a key is given and no algorithm is.
     * @param key a public key
     * @return the highest-priority accepted signature algorithm the key can produce, under the same key rules as
     *         {@link SignatureAlgorithm#canSignWith(SubjectPublicKeyInfo)}
     */
    public Optional<AlgorithmIdentifier> preferredFor(SubjectPublicKeyInfo key) {
        return signatureAlgorithms.stream()
                .filter(this::listed)
                .filter(algId -> SignatureAlgorithm.compatible(algId, key))
                .findFirst();
    }

    /**
     * A readable name for an algorithm.
     * @param algId an algorithm
     * @return its registered name (JOSE/COSE or JCA) when paccor knows it, otherwise its OID
     */
    public static String describe(AlgorithmIdentifier algId) {
        return Optional.ofNullable(algId)
                .flatMap(id -> SignatureAlgorithm.fromIdentifier(id).map(SignatureAlgorithm::displayName)
                        .or(() -> HashAlgorithm.fromOid(id.getAlgorithm()).map(HashAlgorithm::getJcaName))
                        .or(() -> AlgorithmSupport.signatureHashOid(id)
                                .filter(_ -> AlgorithmSupport.isRsaPss(id.getAlgorithm()))
                                .flatMap(HashAlgorithm::fromOid)
                                .map(hash -> "RSASSA-PSS with " + hash.getJcaName()))
                        .or(() -> Optional.ofNullable(AlgorithmSupport.printSignatureNameOrOid(id))))
                .orElse("no algorithm");
    }

    @NonNull
    @Override
    public String toString() {
        return policy + " signatures " + signatureAlgorithms.stream().map(AlgorithmPreferences::describe).collect(Collectors.joining(", ", "[", "]"))
                + " hashes " + hashAlgorithms.stream().map(HashAlgorithm::getJcaName).collect(Collectors.joining(", ", "[", "]"));
    }
}
