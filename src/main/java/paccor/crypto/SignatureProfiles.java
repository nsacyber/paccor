package paccor.crypto;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;
import lombok.extern.java.Log;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;

/**
 * Chooses the signature algorithm for a new certificate, and lists the signature profile IDs (the
 * {@link SignatureAlgorithm} entries offered for new certificates).
 */
@Log
public final class SignatureProfiles {
    /**
     * Not instantiated: the class has only static members.
     */
    private SignatureProfiles() {
    }

    private static final Map<String, AlgorithmIdentifier> PROFILES = SignatureAlgorithm.stream()
            .filter(SignatureAlgorithm::isProfile)
            .collect(Collectors.collectingAndThen(
                    Collectors.toMap(algorithm -> algorithm.getProfileId().orElseThrow(), SignatureAlgorithm::getIdentifier,
                            (a, b) -> a, LinkedHashMap::new),
                    Collections::unmodifiableMap));

    /**
     * The signature algorithms offered as profiles for new certificates.
     * @return profile ID to identifier
     */
    public static Map<String, AlgorithmIdentifier> profiles() {
        return PROFILES;
    }

    /**
     * The algorithm of a profile.
     * @param profile a profile ID, ignoring case
     * @return its identifier
     * @throws IllegalArgumentException if it is not a profile ID
     */
    public static AlgorithmIdentifier algIdFor(String profile) {
        return PROFILES.entrySet().stream()
                .filter(entry -> entry.getKey().equalsIgnoreCase(profile))
                .map(Map.Entry::getValue)
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unknown sig profile: " + profile));
    }

    /**
     * {@link #choose} without a hash choice and without consulting an algorithm list ({@link AlgorithmPolicy#IGNORED}).
     * @param signature a signature algorithm reference in text form, or null
     * @param issuer issuer certificate, or null
     * @param recorded algorithm from an existing envelope, or null
     * @return the algorithm, or null if none is available
     */
    public static AlgorithmIdentifier resolve(String signature, X509CertificateHolder issuer, AlgorithmIdentifier recorded) {
        return resolve(signature, issuer, recorded, AlgorithmPreferences.defaults(AlgorithmPolicy.IGNORED));
    }

    /**
     * {@link #choose} without a hash choice.
     * @param signature a signature algorithm reference in text form, or null
     * @param issuer issuer certificate, or null
     * @param recorded algorithm from an existing envelope, or null
     * @param preferences accepted algorithm lists, which also decide among several candidates
     * @return the algorithm, or null if none is available
     */
    public static AlgorithmIdentifier resolve(String signature, X509CertificateHolder issuer, AlgorithmIdentifier recorded,
                                       AlgorithmPreferences preferences) {
        return choose(Optional.ofNullable(signature).filter(text -> !text.isBlank()).map(AlgorithmReference::parse).orElse(null),
                null, issuer, recorded, preferences);
    }

    /**
     * Choose the signature algorithm for a new certificate.
     * <ol>
     *   <li>With a signature reference: the algorithm it names. A scheme (TPM_ALG_ECDSA, {@code RSASSA-PSS}) takes the
     *       hash reference, or without one the issuer key's default within that scheme. A hash reference given with a
     *       complete algorithm must agree with it. A reference naming several algorithms ({@code ML-DSA}) is narrowed by
     *       the issuer key.</li>
     *   <li>With only a hash reference: the issuer key's default scheme with that hash.</li>
     *   <li>Otherwise, with an issuer: the default for the issuer's key when it is accepted, else the highest-priority
     *       accepted algorithm the key can use (with the policy IGNORED, the default as is).</li>
     *   <li>Otherwise the algorithm already recorded in the envelope.</li>
     * </ol>
     * With an issuer, the algorithm must suit the issuer key: its type, ML-DSA parameter set, ECDSA curve (the hash
     * follows the curve), and the parameters an RSASSA-PSS key restricts. An algorithm outside the accepted lists is an
     * error under {@link AlgorithmPolicy#ENFORCED} and a warning under {@link AlgorithmPolicy#INFORMATIONAL}.
     *
     * @param signature signature algorithm reference, or null
     * @param hash hash algorithm reference, or null
     * @param issuer issuer certificate, or null
     * @param recorded algorithm from an existing envelope, or null
     * @param preferences accepted algorithms; null means the defaults, ENFORCED
     * @return the algorithm, or null if none is available
     * @throws IllegalArgumentException if a reference is unknown, the choice is impossible or ambiguous, does not suit
     *                                  the issuer key, or is rejected by the preferences
     */
    public static AlgorithmIdentifier choose(AlgorithmReference signature, AlgorithmReference hash, X509CertificateHolder issuer,
                                      AlgorithmIdentifier recorded, AlgorithmPreferences preferences) {
        AlgorithmPreferences prefs = Optional.ofNullable(preferences).orElseGet(() -> AlgorithmPreferences.defaults(AlgorithmPolicy.ENFORCED));
        Optional<SubjectPublicKeyInfo> key = Optional.ofNullable(issuer).map(X509CertificateHolder::getSubjectPublicKeyInfo);
        Optional<HashAlgorithm> hashAlgorithm = Optional.ofNullable(hash).map(reference -> AlgorithmResolver.hash(reference)
                .orElseThrow(() -> new IllegalArgumentException("Unknown hash algorithm: " + reference)));
        if (signature != null) {
            AlgorithmIdentifier chosen = fromSignature(signature, hashAlgorithm, key, prefs);
            return requireAccepted(chosen, "Signature algorithm " + signature, prefs);
        }
        if (hashAlgorithm.isPresent()) {
            SubjectPublicKeyInfo issuerKey = key.orElseThrow(() -> new IllegalArgumentException(
                    "A hash algorithm alone needs an issuer certificate to choose the signature scheme."));
            return requireAccepted(fromHash(hashAlgorithm.get(), issuerKey), "Signature algorithm with " + hashAlgorithm.get().getJcaName(), prefs);
        }
        if (key.isPresent()) {
            return fromIssuer(key.get(), prefs);
        }
        return Optional.ofNullable(recorded)
                .map(SignatureProfiles::withRequiredNullParameters)
                .map(algId -> requireAccepted(algId, "The envelope's signature algorithm", prefs))
                .orElse(null);
    }

    private static AlgorithmIdentifier fromSignature(AlgorithmReference signature, Optional<HashAlgorithm> hash,
                                              Optional<SubjectPublicKeyInfo> key, AlgorithmPreferences prefs) {
        AlgorithmResolver.SignatureMatch match = AlgorithmResolver.signature(signature);
        if (match.isEmpty()) {
            throw new IllegalArgumentException("Unknown signature algorithm: " + signature);
        }
        List<AlgorithmIdentifier> candidates;
        if (match.schemeNeedingHash().isPresent()) {
            SignatureFamily scheme = match.schemeNeedingHash().get();
            candidates = hash.map(h -> SignatureAlgorithm.withHash(scheme, h).stream().toList())
                    .or(() -> key.flatMap(SignatureAlgorithm::defaultFor)
                            .filter(algId -> SignatureFamily.of(algId.getAlgorithm()).filter(scheme::equals).isPresent())
                            .map(List::of))
                    .orElseThrow(() -> new IllegalArgumentException(signature + " names a signature scheme; give its hash"
                            + " algorithm, or an issuer certificate whose key decides it."));
            if (candidates.isEmpty()) {
                throw new IllegalArgumentException(signature + " has no variant with " + hash.map(HashAlgorithm::getJcaName).orElse("?") + ".");
            }
        } else {
            candidates = match.algorithms().stream()
                    .filter(algId -> hash.map(h -> AlgorithmSupport.signatureHashOid(algId).filter(h.getOid()::equals).isPresent()).orElse(true))
                    .toList();
            if (candidates.isEmpty()) {
                throw new IllegalArgumentException(signature + " does not use the hash " + hash.map(HashAlgorithm::getJcaName).orElse("?") + ".");
            }
        }
        if (key.isPresent()) {
            List<AlgorithmIdentifier> usable = candidates.stream().filter(algId -> SignatureAlgorithm.compatible(algId, key.get())).toList();
            if (usable.isEmpty()) {
                throw new IllegalArgumentException(signature + " (" + AlgorithmPreferences.describe(candidates.getFirst())
                        + ") cannot sign with the issuer's key (" + describe(key.get()) + ").");
            }
            candidates = usable;
        }
        if (candidates.size() == 1) {
            return candidates.getFirst();
        }
        List<AlgorithmIdentifier> options = candidates;
        Optional<AlgorithmIdentifier> preferred = key.flatMap(k -> prefs.signatureAlgorithms().stream()
                .filter(accepted -> options.stream().anyMatch(candidate -> AlgorithmSupport.sameAlgorithm(candidate, accepted)))
                .findFirst());
        return preferred.orElseThrow(() -> new IllegalArgumentException(signature + " names several algorithms ("
                + options.stream().map(AlgorithmPreferences::describe).collect(Collectors.joining(", "))
                + "); name one, or give an issuer certificate whose key decides it."));
    }

    /**
     * The issuer key's default scheme with the given hash.
     */
    private static AlgorithmIdentifier fromHash(HashAlgorithm hash, SubjectPublicKeyInfo key) {
        SignatureFamily family = SignatureAlgorithm.defaultFor(key)
                .flatMap(algId -> SignatureFamily.of(algId.getAlgorithm()))
                .orElseThrow(() -> noDefault(key));
        return SignatureAlgorithm.withHash(family, hash)
                .filter(algId -> SignatureAlgorithm.compatible(algId, key))
                .orElseThrow(() -> new IllegalArgumentException("The issuer's key (" + describe(key) + ") cannot sign with "
                        + hash.getJcaName() + "; for ECDSA the hash follows the curve, and ML-DSA uses no separate hash."));
    }

    private static AlgorithmIdentifier fromIssuer(SubjectPublicKeyInfo key, AlgorithmPreferences prefs) {
        Optional<AlgorithmIdentifier> inferred = SignatureAlgorithm.defaultFor(key);
        if (prefs.policy() == AlgorithmPolicy.IGNORED || inferred.filter(prefs::listed).isPresent()) {
            return inferred.orElseThrow(() -> noDefault(key));
        }
        Optional<AlgorithmIdentifier> preferred = prefs.preferredFor(key);
        if (preferred.isPresent()) {
            return preferred.get();
        }
        if (inferred.isPresent()) {
            return requireAccepted(inferred.get(), "The default algorithm for the issuer key", prefs);
        }
        throw new IllegalArgumentException(noDefault(key).getMessage() + "; no accepted algorithm fits the issuer key either");
    }

    private static AlgorithmIdentifier requireAccepted(AlgorithmIdentifier algId, String subject, AlgorithmPreferences prefs) {
        prefs.check(algId, subject).ifPresent(finding -> {
            if (!prefs.accepts(algId)) {
                throw new IllegalArgumentException(finding + " Choose another algorithm or change the accepted algorithm lists.");
            }
            log.warning(finding);
        });
        return algId;
    }

    /**
     * An algorithm recorded in an envelope by another tool may omit the NULL parameters PKCS#1 v1.5 requires
     * (RFC 4055); ECDSA, EdDSA and ML-DSA identifiers must omit them (RFC 5758, RFC 8410, RFC 9881) and are left as
     * they are.
     */
    private static AlgorithmIdentifier withRequiredNullParameters(AlgorithmIdentifier algId) {
        return algId.getParameters() == null && algId.getAlgorithm().on(PKCSObjectIdentifiers.pkcs_1)
                ? new AlgorithmIdentifier(algId.getAlgorithm(), DERNull.INSTANCE)
                : algId;
    }

    /**
     * Infer the signature algorithm from the issuer's public key (not from the algorithm that signed the issuer's
     * own certificate, which belongs to the issuer's issuer).
     *
     * @param issuer issuer certificate, or null
     * @return the default algorithm for the issuer's key, or null if no issuer was given
     * @throws IllegalArgumentException if the key algorithm or curve has no default; choose a signature algorithm
     */
    public static AlgorithmIdentifier inferAlgIdFromIssuer(X509CertificateHolder issuer) {
        if (issuer == null) return null;
        SubjectPublicKeyInfo key = issuer.getSubjectPublicKeyInfo();
        return SignatureAlgorithm.defaultFor(key).orElseThrow(() -> noDefault(key));
    }

    private static IllegalArgumentException noDefault(SubjectPublicKeyInfo key) {
        return new IllegalArgumentException("Cannot infer a signature algorithm for the issuer key (" + describe(key)
                + "); choose a signature algorithm");
    }

    private static String describe(SubjectPublicKeyInfo key) {
        AlgorithmIdentifier keyAlg = key.getAlgorithm();
        return keyAlg.getAlgorithm().getId() + Optional.ofNullable(keyAlg.getParameters()).map(p -> ", " + p).orElse("");
    }
}
