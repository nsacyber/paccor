package paccor.validator;

import java.io.File;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.stream.IntStream;
import lombok.Builder;
import lombok.extern.java.Log;
import org.bouncycastle.cert.X509CertificateHolder;
import paccor.cert.CertType;
import paccor.cert.PlatformCertificate;
import paccor.cert.PlatformCertificateHolders;
import paccor.crypto.AlgorithmPreferences;
import paccor.crypto.CertificateValidity;
import paccor.tcg.credential.CertificateIdentifier;
import paccor.tcg.credential.OidNames;
import paccor.tcg.credential.CertificateIdentifierTrait;
import paccor.tcg.credential.PlatformConfigurationV3;
import paccor.validator.PreviousCertificateLoader.ResolvedPrevious;

/**
 * Validates and materializes the previous platform certificate chain.
 * Previous certificates may be given as files ({@code previousPlatformCertificates}), already parsed
 * ({@code previousCertificates}), or both. Each must be signed by the issuer certificate, an issuer candidate, or a
 * trust anchor.
 */
@Builder
@Log
public final class PreviousPlatformCertificateValidator {
    private final List<File> previousPlatformCertificates;
    private final List<PlatformCertificate> previousCertificates;
    private final X509CertificateHolder issuerCertificate;
    private final List<X509CertificateHolder> issuerCandidates;
    private final List<X509CertificateHolder> trustAnchors;
    private final ComponentMatcher matcher;
    @Builder.Default private final Clock clock = Clock.systemUTC();
    @Builder.Default private final ValidityPolicy validityPolicy = ValidityPolicy.INFORMATIONAL;
    private final AlgorithmPreferences algorithmPreferences;

    /**
     * Creates a new PreviousPlatformCertificateValidator.
     * @param previousPlatformCertificates the previous platform certificates
     * @param previousCertificates the previous certificates
     * @param issuerCertificate the issuer certificate
     * @param issuerCandidates the issuer candidates
     * @param trustAnchors the trust anchors
     * @param matcher the matcher
     * @param clock source of the current time
     * @param validityPolicy the validity policy
     * @param algorithmPreferences the algorithm preferences
     */
    PreviousPlatformCertificateValidator(
            List<File> previousPlatformCertificates,
            List<PlatformCertificate> previousCertificates,
            X509CertificateHolder issuerCertificate,
            List<X509CertificateHolder> issuerCandidates,
            List<X509CertificateHolder> trustAnchors,
            ComponentMatcher matcher,
            Clock clock,
            ValidityPolicy validityPolicy,
            AlgorithmPreferences algorithmPreferences) {
        this.previousPlatformCertificates = previousPlatformCertificates;
        this.previousCertificates = previousCertificates;
        this.issuerCertificate = issuerCertificate;
        this.issuerCandidates = issuerCandidates;
        this.trustAnchors = trustAnchors;
        this.matcher = matcher;
        this.clock = clock;
        this.validityPolicy = validityPolicy;
        this.algorithmPreferences = algorithmPreferences;
    }

    /**
     * Applies the chain of previous platform certificates to the current configuration.
     * @param certificate the certificate being validated
     * @param current its canonical platform configuration
     * @return the materialized configuration, or null if the chain could not be applied
     */
    public PlatformConfigurationV3 materialize(PlatformCertificate certificate, PlatformConfigurationV3 current) {
        return materializeDetailed(certificate, current).configuration().orElse(null);
    }

    /**
     * Same as {@link #materialize(PlatformCertificate, PlatformConfigurationV3)}, also returning why previous
     * certificates were rejected or why the chain could not be applied.
     * @param certificate the certificate being validated
     * @param current its canonical platform configuration
     * @return the materialized configuration, if any, and the problems found
     */
    public MaterializationResult materializeDetailed(PlatformCertificate certificate, PlatformConfigurationV3 current) {
        IssueLog issues = new IssueLog(log);
        return new MaterializationResult(materialize(certificate, current, issues), issues.issues());
    }

    private Optional<PlatformConfigurationV3> materialize(PlatformCertificate certificate, PlatformConfigurationV3 current, IssueLog issues) {
        // A delta without a platform configuration attribute records no component changes.
        Optional<PlatformConfigurationV3> leaf = Optional.ofNullable(current)
                .or(() -> Optional.of(certificate)
                        .filter(PlatformCertificate::isDelta)
                        .map(delta -> PlatformConfigurationV3.builder().build()));
        if (leaf.isEmpty()) {
            issues.warn("The certificate has no platform configuration to validate.");
            return Optional.empty();
        }

        if (!hasPreviousCertificates()) {
            if (certificate.requiresPreviousPlatformCertificates()) {
                issues.warn("The certificate is a delta or rebase, or lists previous platform certificates, "
                        + "but no previous platform certificates were supplied.");
                return Optional.empty();
            }
            return leaf;
        }

        Clock evaluationClock = Clock.fixed(clock.instant(), ZoneOffset.UTC);
        List<ResolvedPrevious> resolved = PreviousCertificateLoader.builder()
                .issuerCertificate(issuerCertificate)
                .issuerCandidates(issuerCandidates)
                .trustAnchors(trustAnchors)
                .clock(evaluationClock)
                .validityPolicy(validityPolicy)
                .algorithmPreferences(algorithmPreferences)
                .build()
                .load(previousPlatformCertificates, previousCertificates, issues);
        List<CertificateIdentifierTrait> chain = certificate.previousPlatformCertificateTraits();
        // When a chain is present it is authoritative; a chain that fails must not fall back to holder matching.
        return chain != null && !chain.isEmpty()
                ? materializeChain(certificate, chain, resolved, leaf.get(), evaluationClock, issues)
                : materializeWithoutChain(certificate, resolved, leaf.get(), evaluationClock, issues);
    }

    private boolean hasPreviousCertificates() {
        return !Optional.ofNullable(previousPlatformCertificates).orElse(List.of()).isEmpty()
                || !Optional.ofNullable(previousCertificates).orElse(List.of()).isEmpty();
    }

    private Optional<PlatformConfigurationV3> materializeWithoutChain(
            PlatformCertificate certificate, List<ResolvedPrevious> resolved,
            PlatformConfigurationV3 current, Clock evaluationClock, IssueLog issues) {
        if (!certificate.requiresPreviousPlatformCertificates()) {
            return Optional.of(current);
        }
        Optional<ResolvedPrevious> match = resolved.stream()
                .filter(previous -> PlatformCertificateHolders.holderMatches(certificate, previous.certificate()))
                .filter(previous -> acceptsValidity(previous.certificate(), evaluationClock, issues))
                .findFirst();
        if (match.isEmpty()) {
            issues.warn("No previous platform certificate matches the holder of the certificate being validated.");
        }
        return match.flatMap(previous -> mergeCurrent(certificate, previous.configuration(), current, issues));
    }

    private Optional<PlatformConfigurationV3> materializeChain(
            PlatformCertificate certificate, List<CertificateIdentifierTrait> chain,
            List<ResolvedPrevious> resolved, PlatformConfigurationV3 current, Clock evaluationClock, IssueLog issues) {
        Optional<ChainProgress> applied = resolveChainStart(chain, issues)
                .map(start -> applyResolvedChain(chain, resolved, start, evaluationClock, issues))
                .filter(progress -> !progress.failed());
        if (applied.isPresent() && (certificate.getCertType() == null || applied.get().configuration() == null)) {
            issues.warn("The previous platform certificate chain did not produce a platform configuration.");
            return Optional.empty();
        }
        if (applied.isPresent() && !PlatformCertificateHolders.holderConsistent(certificate, applied.get().anchor())) {
            issues.warn("The certificate's holder is not consistent with the base or rebase certificate it builds on.");
            return Optional.empty();
        }
        return applied.flatMap(progress -> mergeCurrent(certificate, progress.configuration(), current, issues));
    }

    private ChainProgress applyResolvedChain(
            List<CertificateIdentifierTrait> chain, List<ResolvedPrevious> resolved,
            int start, Clock evaluationClock, IssueLog issues) {
        ChainProgress progress = ChainProgress.initial();
        for (int index = start; index < chain.size() && !progress.failed(); index++) {
            progress = applyTrait(progress, chain.get(index), resolved, evaluationClock, issues);
        }
        return progress;
    }

    private ChainProgress applyTrait(
            ChainProgress progress, CertificateIdentifierTrait trait,
            List<ResolvedPrevious> resolved, Clock evaluationClock, IssueLog issues) {
        return Optional.ofNullable(trait)
                .flatMap(value -> resolved.stream()
                        .filter(r -> r.certificate().identifies(value.getTraitValue()))
                        .findFirst())
                .map(previous -> acceptsValidity(previous.certificate(), evaluationClock, issues)
                        ? applyResolvedTrait(progress, trait, previous, issues) : ChainProgress.failure())
                .orElseGet(() -> Optional.ofNullable(trait)
                        .map(value -> missingTrait(value, issues))
                        .orElse(progress));
    }

    private ChainProgress applyResolvedTrait(ChainProgress progress, CertificateIdentifierTrait trait,
                                             ResolvedPrevious previous, IssueLog issues) {
        Optional<CertType> declared = ComponentValidator.certTypeOf(trait);
        if (declared.isEmpty()) {
            issues.warn("Previous platform certificate entry has an unrecognized category "
                    + OidNames.describe(trait.getTraitCategory()) + ": " + describe(trait));
            return ChainProgress.failure();
        }
        CertType actual = previous.certificate().getCertType();
        if (actual != null && actual != declared.get()) {
            issues.warn("Previous platform certificate is listed as " + declared.get()
                    + " but its credential type is " + actual + ": " + describe(trait));
            return ChainProgress.failure();
        }
        if (declared.get() != CertType.DELTA) {
            if (progress.anchor() != null) {
                issues.warn("Previous platform certificates list a " + declared.get()
                        + " certificate after the chain's starting certificate: " + describe(trait));
                return ChainProgress.failure();
            }
            return ChainProgress.success(previous.configuration(), previous.certificate());
        }
        if (progress.configuration() == null || progress.anchor() == null
                || !PlatformCertificateHolders.holderConsistent(previous.certificate(), progress.anchor())) {
            issues.warn("Previous delta certificate does not identify the certificate it is applied on top of: "
                    + describe(trait));
            return ChainProgress.failure();
        }
        return ComponentValidator.materializeComponents(progress.configuration(), List.of(previous.configuration()), componentMatcher())
                .map(configuration -> ChainProgress.success(configuration, progress.anchor()))
                .orElseGet(() -> {
                    issues.warn("Previous delta certificate could not be applied: " + describe(trait));
                    return ChainProgress.failure();
                });
    }

    private static String describe(CertificateIdentifierTrait trait) {
        return Optional.ofNullable(trait.getTraitValue()).map(CertificateIdentifier::describe).orElse("no identifier");
    }

    private ChainProgress missingTrait(CertificateIdentifierTrait trait, IssueLog issues) {
        issues.warn("Missing previous platform certificate: " + describe(trait));
        return ChainProgress.failure();
    }

    private Optional<PlatformConfigurationV3> mergeCurrent(PlatformCertificate certificate, PlatformConfigurationV3 accumulated,
                                                           PlatformConfigurationV3 current, IssueLog issues) {
        if (!certificate.isDelta()) {
            return Optional.of(current);
        }
        Optional<PlatformConfigurationV3> merged = ComponentValidator.materializeComponents(accumulated, List.of(current), componentMatcher());
        if (merged.isEmpty()) {
            issues.warn("The certificate's delta components could not be applied to the previous platform configuration.");
        }
        return merged;
    }

    /**
     * The chain is applied from its last rebase, or else from its single base.
     * @return index of the entry to start from, or empty if the chain cannot be applied
     */
    private Optional<Integer> resolveChainStart(List<CertificateIdentifierTrait> chain, IssueLog issues) {
        if (chain.stream().anyMatch(trait -> ComponentValidator.certTypeOf(trait).isEmpty())) {
            issues.warn("Previous platform certificates contain an entry with an unrecognized category.");
            return Optional.empty();
        }
        if (chain.stream().filter(ComponentValidator::isBaseTrait).count() > 1) {
            issues.warn("Previous platform certificates contain more than one base certificate.");
            return Optional.empty();
        }
        return lastIndexOf(chain, CertType.REBASE)
                .or(() -> lastIndexOf(chain, CertType.BASE))
                .or(() -> {
                    issues.warn("No base or rebase certificate found in PreviousPlatformCertificates.");
                    return Optional.empty();
                });
    }

    private static Optional<Integer> lastIndexOf(List<CertificateIdentifierTrait> chain, CertType type) {
        return IntStream.range(0, chain.size()).boxed()
                .filter(index -> ComponentValidator.certTypeOf(chain.get(index)).filter(type::equals).isPresent())
                .reduce((earlier, later) -> later);
    }

    private ComponentMatcher componentMatcher() {
        return Optional.ofNullable(matcher).orElse(ComponentMatcher.NORMALIZED);
    }

    private boolean acceptsValidity(PlatformCertificate certificate, Clock evaluationClock, IssueLog issues) {
        if (!ValidityPolicy.orDefault(validityPolicy).enforcesCertificates()) return true;
        CertificateValidity validity = CertificateValidity.at(certificate, evaluationClock.instant());
        if (validity != CertificateValidity.OK) {
            issues.warn("Previous platform certificate validity: " + validity + " as of "
                    + evaluationClock.instant() + " (enforced): " + certificate.serialNumber());
        }
        return validity == CertificateValidity.OK;
    }

    private record ChainProgress(PlatformConfigurationV3 configuration, PlatformCertificate anchor, boolean failed) {
        private static ChainProgress initial() {
            return new ChainProgress(null, null, false);
        }

        private static ChainProgress success(PlatformConfigurationV3 configuration, PlatformCertificate anchor) {
            return new ChainProgress(configuration, anchor, false);
        }

        private static ChainProgress failure() {
            return new ChainProgress(null, null, true);
        }
    }
}
