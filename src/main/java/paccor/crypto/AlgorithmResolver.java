package paccor.crypto;

import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

/**
 * Resolves {@link AlgorithmReference}s against the {@link SignatureAlgorithm} and {@link HashAlgorithm} catalogs,
 * which hold every name, OID and registry value. A signature reference resolves to concrete algorithms, or to a
 * scheme whose hash is chosen separately.
 */
public final class AlgorithmResolver {
    /**
     * Not instantiated: the class has only static members.
     */
    private AlgorithmResolver() {
    }


    /**
     * What a signature reference names.
     * @param algorithms concrete algorithms; for a scheme whose key decides the rest (ML-DSA, EdDSA), every member
     * @param schemeNeedingHash the scheme, when the reference leaves the hash to be chosen
     */
    public record SignatureMatch(List<AlgorithmIdentifier> algorithms, Optional<SignatureFamily> schemeNeedingHash) {
        static final SignatureMatch NONE = new SignatureMatch(List.of(), Optional.empty());

        /**
         * Whether the reference named nothing paccor knows.
         * @return true if there is neither an algorithm nor a scheme
         */
        public boolean isEmpty() {
            return algorithms.isEmpty() && schemeNeedingHash.isEmpty();
        }

        /**
         * The algorithms named, with a scheme combined with each hash.
         * @param hashes hashes to combine with a scheme, in priority order
         * @return the concrete algorithms, then the scheme with each hash
         */
        public List<AlgorithmIdentifier> with(List<HashAlgorithm> hashes) {
            return Stream.concat(algorithms.stream(), schemeNeedingHash.stream()
                            .flatMap(scheme -> hashes.stream().flatMap(hash -> SignatureAlgorithm.withHash(scheme, hash).stream())))
                    .distinct()
                    .toList();
        }

        static SignatureMatch of(Stream<SignatureAlgorithm> algorithms) {
            return new SignatureMatch(algorithms.map(SignatureAlgorithm::getIdentifier).toList(), Optional.empty());
        }

        static SignatureMatch scheme(SignatureFamily family) {
            return family.isNeedsHash()
                    ? new SignatureMatch(List.of(), Optional.of(family))
                    : of(SignatureAlgorithm.ofFamily(family));
        }
    }

    /**
     * Resolves a signature algorithm reference.
     * @param reference a signature algorithm reference
     * @return what it names; empty if paccor cannot resolve it
     */
    public static SignatureMatch signature(AlgorithmReference reference) {
        return switch (reference) {
            case AlgorithmReference.Named named -> SignatureAlgorithm.fromName(named.name()).map(algorithm -> SignatureMatch.of(Stream.of(algorithm)))
                    .or(() -> SignatureFamily.fromSchemeName(named.name()).map(SignatureMatch::scheme))
                    .or(() -> oid(named.name()).flatMap(AlgorithmResolver::signatureByOid))
                    .orElse(SignatureMatch.NONE);
            case AlgorithmReference.Registered registered -> switch (registered.registry()) {
                case TPM_ALG_ID -> SignatureFamily.fromTpmScheme(registered.value()).map(SignatureMatch::scheme).orElse(SignatureMatch.NONE);
                case COSE -> SignatureMatch.of(SignatureAlgorithm.fromCoseId(registered.value()));
                case TCG_DICE -> SignatureMatch.NONE;
            };
        };
    }

    /**
     * Resolves a hash algorithm reference.
     * @param reference a hash algorithm reference
     * @return the hash it names, if paccor knows it
     */
    public static Optional<HashAlgorithm> hash(AlgorithmReference reference) {
        return switch (reference) {
            case AlgorithmReference.Named named -> HashAlgorithm.fromName(named.name())
                    .or(() -> oid(named.name()).flatMap(HashAlgorithm::fromOid));
            case AlgorithmReference.Registered registered -> switch (registered.registry()) {
                case TPM_ALG_ID -> HashAlgorithm.fromTpmAlgId(registered.value());
                case COSE -> HashAlgorithm.fromCoseId(registered.value());
                case TCG_DICE -> Optional.empty();
            };
        };
    }

    /**
     * The RSASSA-PSS OID alone names the scheme; its parameters (the hash) come from the hash choice.
     */
    private static Optional<SignatureMatch> signatureByOid(ASN1ObjectIdentifier oid) {
        return SignatureAlgorithm.firstWithOid(oid).map(algorithm -> algorithm.getFamily() == SignatureFamily.RSA_PSS
                ? SignatureMatch.scheme(SignatureFamily.RSA_PSS)
                : SignatureMatch.of(Stream.of(algorithm)));
    }

    private static Optional<ASN1ObjectIdentifier> oid(String text) {
        return Optional.ofNullable(ASN1ObjectIdentifier.tryFromID(text));
    }

    /**
     * The names the catalogs know, for documentation and tests.
     * @return every name the catalogs recognizes.
     */
    public static Stream<String> names() {
        return Stream.of(
                SignatureAlgorithm.stream().flatMap(SignatureAlgorithm::names),
                Stream.of(SignatureFamily.values()).flatMap(family -> family.getSchemeName().stream()),
                Stream.of(HashAlgorithm.values()).map(HashAlgorithm::getJcaName))
                .flatMap(names -> names)
                .distinct();
    }
}
