package paccor.crypto;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Level;
import java.util.stream.Collectors;
import lombok.extern.java.Log;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.CertException;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.path.CertPath;
import org.bouncycastle.cert.path.CertPathValidation;
import org.bouncycastle.cert.path.CertPathValidationResult;
import org.bouncycastle.cert.path.validations.BasicConstraintsValidation;
import org.bouncycastle.cert.path.validations.KeyUsageValidation;
import org.bouncycastle.cert.path.validations.ParentCertIssuedValidation;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.OperatorCreationException;
import paccor.cert.PlatformCertificate;
import paccor.tcg.credential.OidNames;

/**
 * Validates certificate signatures and certificate paths to self-signed trust anchors.
 * <p>
 * Path validation works for any X.509 certificate chain (platform certificate issuers, EK and IDevID chains,
 * signing certificates). It checks issuer names and signatures (including ML-DSA), basic constraints, key usage,
 * certificate policies under the RFC 5280 defaults, and that no critical extension is left unprocessed. Validity
 * windows are checked at the supplied clock unless path validity enforcement is turned off.
 */
@Log
public final class IssuerCertificateChecker {
    private final Clock clock;
    private final boolean enforcePathValidity;
    private final AlgorithmPreferences algorithmPreferences;

    /**
     * Creates a checker that evaluates validity windows at the current time.
     */
    public IssuerCertificateChecker() {
        this(Clock.systemUTC());
    }

    /**
     * Uses the supplied clock for issuer, intermediate, and trust-anchor validity windows.
     * @param clock source of the evaluation instant for validity windows
     */
    public IssuerCertificateChecker(Clock clock) {
        this(clock, true);
    }

    /**
     * Creates a checker with the default algorithm lists, under the INFORMATIONAL policy.
     * @param clock source of the evaluation instant for validity windows
     * @param enforcePathValidity if false, certificates in the path are accepted outside their validity windows
     */
    public IssuerCertificateChecker(Clock clock, boolean enforcePathValidity) {
        this(clock, enforcePathValidity, AlgorithmPreferences.defaults(AlgorithmPolicy.INFORMATIONAL));
    }

    /**
     * Creates a checker.
     * @param clock source of the evaluation instant for validity windows
     * @param enforcePathValidity if false, certificates in the path are accepted outside their validity windows
     * @param algorithmPreferences accepted signature algorithms for checked certificates and path links (not for a
     *                             trust anchor's own self-signature); null means the default list, INFORMATIONAL
     */
    public IssuerCertificateChecker(Clock clock, boolean enforcePathValidity, AlgorithmPreferences algorithmPreferences) {
        this.clock = Objects.requireNonNull(clock, "clock");
        this.enforcePathValidity = enforcePathValidity;
        this.algorithmPreferences = Optional.ofNullable(algorithmPreferences)
                .orElseGet(() -> AlgorithmPreferences.defaults(AlgorithmPolicy.INFORMATIONAL));
    }

    /**
     * Reports an algorithm outside the accepted list and says whether it may be used.
     */
    private boolean algorithmAccepted(AlgorithmIdentifier algId, String subject) {
        algorithmPreferences.check(algId, subject).ifPresent(log::warning);
        return algorithmPreferences.accepts(algId);
    }

    /**
     * Verifies a platform certificate's signature with an issuer's key, after checking the signature algorithm against
     * the algorithm lists.
     * @param platform the platform certificate
     * @param issuer the issuer's certificate
     * @return true if the algorithm is accepted and the issuer's key verifies the signature
     */
    public boolean validateSignature(PlatformCertificate platform, X509CertificateHolder issuer) {
        try {
            if (platform == null || !algorithmAccepted(platform.extractSignatureAlgorithm(), "The platform certificate signature")) {
                return false;
            }
            ContentVerifierProvider verifier = SignatureService.buildWithDefault(issuer);
            return platform.isSignatureValid(verifier);
        } catch (OperatorCreationException | CertException | RuntimeException e) {
            log.log(Level.FINE, "Issuer Certificate Checker validate signature check threw", e);
            return false;
        }
    }

    /**
     * Verifies a certificate's signature with an issuer's key, after checking the signature algorithm.
     * @param subject any X.509 certificate
     * @param issuer candidate issuer
     * @return true if the issuer's key verifies the subject's signature
     */
    public boolean validateSignature(X509CertificateHolder subject, X509CertificateHolder issuer) {
        try {
            return subject != null && issuer != null
                    && algorithmAccepted(subject.getSignatureAlgorithm(), "The signature of " + describe(subject))
                    && subject.isSignatureValid(SignatureService.buildWithDefault(issuer));
        } catch (OperatorCreationException | CertException | RuntimeException e) {
            log.log(Level.FINE, "Issuer Certificate Checker validate signature check threw", e);
            return false;
        }
    }

    /**
     * Finds the certificate that signed a platform certificate.
     * @param platform platform certificate
     * @param candidates possible issuers, in order of preference
     * @return the first candidate whose key verifies the platform certificate's signature
     */
    public Optional<X509CertificateHolder> findSigner(PlatformCertificate platform, Collection<X509CertificateHolder> candidates) {
        return Optional.ofNullable(candidates).orElse(List.of()).stream()
                .filter(Objects::nonNull)
                .filter(candidate -> validateSignature(platform, candidate))
                .findFirst();
    }

    /**
     * Finds the certificate that signed a certificate.
     * @param subject any X.509 certificate
     * @param candidates possible issuers, in order of preference
     * @return the first candidate named as the subject's issuer whose key verifies the subject's signature
     */
    public Optional<X509CertificateHolder> findSigner(X509CertificateHolder subject, Collection<X509CertificateHolder> candidates) {
        return Optional.ofNullable(subject).flatMap(certificate -> Optional.ofNullable(candidates).orElse(List.of()).stream()
                .filter(Objects::nonNull)
                .filter(candidate -> candidate.getSubject().equals(certificate.getIssuer()))
                .filter(candidate -> validateSignature(certificate, candidate))
                .findFirst());
    }

    /**
     * Builds and validates a path from the issuer to a trust anchor.
     * @param issuer the platform certificate's issuer
     * @param trustStoreCertificates trust anchors and intermediate certificates
     * @return true if a valid path was found
     * @see #validateTrustPathDetailed
     */
    public boolean validateTrustPath(X509CertificateHolder issuer, List<X509CertificateHolder> trustStoreCertificates) {
        return validateTrustPathDetailed(issuer, trustStoreCertificates).ok();
    }

    /**
     * Build and validate a path from {@code start} to a self-signed certificate in {@code trustStoreCertificates}.
     * @param start first certificate of the path, typically the issuer of the certificate being validated
     * @param trustStoreCertificates trust anchors and intermediate CA certificates
     * @return the outcome, with the path and the reasons it was rejected
     */
    public TrustPathResult validateTrustPathDetailed(X509CertificateHolder start, List<X509CertificateHolder> trustStoreCertificates) {
        if (start == null) {
            return TrustPathResult.rejected(List.of(), List.of("No certificate was supplied to start the trust path."));
        }
        List<X509CertificateHolder> certificates = Optional.ofNullable(trustStoreCertificates).orElse(List.of()).stream()
                .filter(Objects::nonNull)
                .toList();
        List<X509CertificateHolder> anchors = certificates.stream()
                .filter(IssuerCertificateChecker::isSelfSigned)
                .toList();
        if (anchors.isEmpty()) {
            return TrustPathResult.rejected(List.of(), List.of("No self-signed trust anchor was supplied."));
        }
        Set<String> notes = new LinkedHashSet<>();
        Set<String> algorithmNotes = new LinkedHashSet<>();
        return findPath(start, certificates, anchors, new ArrayList<>(), new HashSet<>(), clock.instant(), notes, algorithmNotes)
                .map(IssuerCertificateChecker::validatePath)
                .orElseGet(() -> new TrustPathResult(false, List.of(), List.copyOf(notes.isEmpty()
                        ? Set.of("No path from " + start.getSubject() + " to a supplied trust anchor.")
                        : notes), List.copyOf(algorithmNotes)));
    }

    /**
     * Find the issuer of {@code leaf} among {@code certificates} and validate the path from that issuer to a
     * self-signed trust anchor. The leaf's validity window is checked when path validity is enforced; its
     * extensions are left to the caller.
     * @param leaf certificate to validate, such as an EK certificate
     * @param certificates trust anchors and intermediate CA certificates
     * @return the outcome; the path starts with the leaf
     */
    public TrustPathResult validateCertificate(X509CertificateHolder leaf, List<X509CertificateHolder> certificates) {
        if (leaf == null) {
            return TrustPathResult.rejected(List.of(), List.of("No certificate was supplied."));
        }
        Optional<String> leafValidity = validityProblem(leaf, clock.instant());
        return leafValidity.map(s ->
                    TrustPathResult.rejected(List.of(leaf), List.of(s)))
                            .orElseGet(() ->
                                    findSigner(leaf, certificates)
                                            .map(signer -> validateTrustPathDetailed(signer, certificates))
                                            .map(result -> new TrustPathResult(result.ok(), prepend(leaf, result.path()), result.issues(), result.algorithmFindings()))
                                            .orElseGet(() -> TrustPathResult.rejected(
                                                    List.of(leaf),
                                                    List.of("No supplied certificate named " + leaf.getIssuer()
                                                            + " verifies the signature of " + describe(leaf) + "."))));
    }

    private static TrustPathResult validatePath(List<X509CertificateHolder> path) {
        try {
            CertPathValidation[] validations = {
                    new ParentCertIssuedValidation(SignatureService.verifierBuilder()),
                    new BasicConstraintsValidation(),
                    new KeyUsageValidation(false),
                    new CertificatePoliciesValidation()
            };
            CertPathValidationResult result = new CertPath(path.toArray(X509CertificateHolder[]::new)).validate(validations);
            Set<?> unhandled = Optional.ofNullable(result.getUnhandledCriticalExtensionOIDs()).orElse(Set.of());
            if (!unhandled.isEmpty()) {
                return TrustPathResult.rejected(path, List.of("Certificate path has critical extension(s) that were not processed: "
                        + unhandled.stream()
                                .map(oid -> oid instanceof ASN1ObjectIdentifier id ? OidNames.describe(id) : String.valueOf(oid))
                                .sorted()
                                .collect(Collectors.joining(", "))));
            }
            if (!result.isValid()) {
                String at = result.getFailingCertIndex() >= 0 && result.getFailingCertIndex() < path.size()
                        ? " at " + describe(path.get(result.getFailingCertIndex())) : "";
                return TrustPathResult.rejected(path, List.of("Certificate path failed validation" + at + ": "
                        + Optional.ofNullable(result.getCause()).map(Throwable::getMessage).orElse("unknown reason")));
            }
            return TrustPathResult.accepted(path);
        } catch (RuntimeException e) {
            return TrustPathResult.rejected(path, List.of("Certificate path could not be validated: " + e.getMessage()));
        }
    }

    private Optional<List<X509CertificateHolder>> findPath(
            X509CertificateHolder current,
            List<X509CertificateHolder> certificates,
            List<X509CertificateHolder> anchors,
            List<X509CertificateHolder> path,
            Set<X509CertificateHolder> seen,
            Instant instant,
            Set<String> notes,
            Set<String> algorithmNotes) {
        Optional<String> validity = validityProblem(current, instant);
        if (validity.isPresent()) {
            notes.add(validity.get());
            return Optional.empty();
        }
        if (!seen.add(current)) {
            return Optional.empty();
        }

        path.add(current);
        if (anchors.contains(current)) {
            return Optional.of(new ArrayList<>(path));
        }

        List<X509CertificateHolder> named = certificates.stream()
                .filter(parent -> parent.getSubject().equals(current.getIssuer()))
                .filter(parent -> !seen.contains(parent))
                .toList();
        if (named.isEmpty()) {
            notes.add("No supplied certificate named " + current.getIssuer() + " to issue " + describe(current) + ".");
        }
        Optional<List<X509CertificateHolder>> found = named.stream()
                .filter(parent -> verifies(parent, current, notes, algorithmNotes))
                .map(parent -> findPath(parent, certificates, anchors, path, seen, instant, notes, algorithmNotes))
                .flatMap(Optional::stream)
                .findFirst();
        if (found.isEmpty()) {
            path.removeLast();
            seen.remove(current);
        }
        return found;
    }

    private boolean verifies(X509CertificateHolder parent, X509CertificateHolder child, Set<String> notes, Set<String> algorithmNotes) {
        Optional<String> finding = algorithmPreferences.check(child.getSignatureAlgorithm(), "The signature of " + describe(child));
        finding.ifPresent(log::warning);
        if (!algorithmPreferences.accepts(child.getSignatureAlgorithm())) {
            finding.ifPresent(notes::add);
            finding.ifPresent(algorithmNotes::add);
            return false;
        }
        try {
            boolean valid = child.isSignatureValid(SignatureService.buildWithDefault(parent));
            if (!valid) {
                notes.add(describe(parent) + " does not verify the signature of " + describe(child) + ".");
            }
            return valid;
        } catch (Exception e) {
            notes.add("Could not verify " + describe(child) + " with " + describe(parent) + ": " + e.getMessage());
            return false;
        }
    }

    private Optional<String> validityProblem(X509CertificateHolder certificate, Instant instant) {
        return Optional.of(CertificateValidity.at(certificate, instant))
                .filter(validity -> enforcePathValidity && validity != CertificateValidity.OK)
                .map(validity -> describe(certificate) + " validity is " + validity + " as of " + instant + ".");
    }

    private static List<X509CertificateHolder> prepend(X509CertificateHolder first, List<X509CertificateHolder> rest) {
        List<X509CertificateHolder> path = new ArrayList<>(List.of(first));
        path.addAll(rest);
        return path;
    }

    private static String describe(X509CertificateHolder certificate) {
        return Optional.ofNullable(certificate)
                .map(value -> Optional.of(String.valueOf(value.getSubject()))
                        .filter(subject -> !subject.isBlank())
                        .orElseGet(() -> "certificate serial " + value.getSerialNumber()))
                .orElse("?");
    }

    private static boolean isSelfSigned(X509CertificateHolder certificate) {
        try {
            return certificate.getSubject().equals(certificate.getIssuer())
                    && certificate.isSignatureValid(SignatureService.buildWithDefault(certificate));
        } catch (Exception ignored) {
            log.log(Level.FINE, "isSelfSigned check failed, but allowing to continue.");
            return false;
        }
    }
}
