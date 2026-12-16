package paccor.validator;

import java.io.File;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import lombok.Builder;
import lombok.extern.java.Log;
import org.bouncycastle.cert.X509CertificateHolder;
import paccor.crypto.AlgorithmPreferences;
import paccor.cert.PlatformCertificate;
import paccor.cert.SubjectAlternativeNameHelper;
import paccor.json.HardwareManifestJsonHelper;
import paccor.normalization.PlatformConfigurationNormalizer;
import paccor.tcg.credential.PlatformConfiguration;
import paccor.tcg.credential.PlatformConfigurationV2;
import paccor.tcg.credential.PlatformConfigurationV3;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TraitMap;

/**
 * Validates expected components, including materialization of previous platform certificates.
 * Previous certificates may be given as files, already parsed, or both. A configured {@code componentMatcher}
 * takes precedence over a matcher name passed to {@link #validate(PlatformCertificate, File, String)}.
 */
@Builder
@Log
public final class ComponentValidationService {
    private final List<File> previousPlatformCertificates;
    private final List<PlatformCertificate> previousCertificates;
    private final X509CertificateHolder issuerCertificate;
    private final List<X509CertificateHolder> issuerCandidates;
    private final List<X509CertificateHolder> trustAnchors;
    private final ComponentMatcher componentMatcher;
    private final boolean allowUncertifiedComponents;
    @Builder.Default
    private final Clock clock = Clock.systemUTC();
    @Builder.Default
    private final ValidityPolicy validityPolicy = ValidityPolicy.INFORMATIONAL;
    private final AlgorithmPreferences algorithmPreferences;

    /**
     * Creates a new ComponentValidationService.
     * @param previousPlatformCertificates the previous platform certificates
     * @param previousCertificates the previous certificates
     * @param issuerCertificate the issuer certificate
     * @param issuerCandidates the issuer candidates
     * @param trustAnchors the trust anchors
     * @param componentMatcher the component matcher
     * @param allowUncertifiedComponents accept components the platform reports that the certificate does not list
     * @param clock source of the current time
     * @param validityPolicy the validity policy
     * @param algorithmPreferences the algorithm preferences
     */
    ComponentValidationService(
            List<File> previousPlatformCertificates,
            List<PlatformCertificate> previousCertificates,
            X509CertificateHolder issuerCertificate,
            List<X509CertificateHolder> issuerCandidates,
            List<X509CertificateHolder> trustAnchors,
            ComponentMatcher componentMatcher,
            boolean allowUncertifiedComponents,
            Clock clock,
            ValidityPolicy validityPolicy,
            AlgorithmPreferences algorithmPreferences) {
        this.previousPlatformCertificates = previousPlatformCertificates;
        this.previousCertificates = previousCertificates;
        this.issuerCertificate = issuerCertificate;
        this.issuerCandidates = issuerCandidates;
        this.trustAnchors = trustAnchors;
        this.componentMatcher = componentMatcher;
        this.allowUncertifiedComponents = allowUncertifiedComponents;
        this.clock = clock;
        this.validityPolicy = validityPolicy;
        this.algorithmPreferences = algorithmPreferences;
    }

    /**
     * Validates the certificate's components against a components JSON file.
     * @param certificate the certificate
     * @param jsonFile the components JSON file
     * @param matcherName the comparison to use, such as {@code normalized}
     * @return true if the components match
     * @throws IllegalArgumentException if no component matcher was configured and the matcher name is unknown
     * @see #validateDetailed
     */
    public boolean validate(PlatformCertificate certificate, File jsonFile, String matcherName) {
        return validateDetailed(certificate, jsonFile, matcherName).ok();
    }

    /**
     * Validate against a components JSON file.
     * @param certificate the certificate being validated
     * @param jsonFile hardware manifest file
     * @param matcherName NORMALIZED (default) or RAW; ignored when a component matcher was configured
     * @return the outcome and every problem found
     * @throws IllegalArgumentException if no component matcher was configured and the matcher name is unknown
     */
    public ComponentValidationResult validateDetailed(PlatformCertificate certificate, File jsonFile, String matcherName) {
        if (jsonFile == null || !jsonFile.exists()) {
            String message = "Components JSON file was not found: " + jsonFile;
            log.warning(message);
            return ComponentValidationResult.failed(List.of(message));
        }
        HardwareManifestJsonHelper manifest;
        try {
            manifest = HardwareManifestJsonHelper.readComponents(jsonFile);
        } catch (IllegalArgumentException e) {
            log.warning(e.getMessage());
            return ComponentValidationResult.failed(List.of(e.getMessage()));
        }
        return validateDetailed(certificate, manifest, matcher(matcherName));
    }

    /**
     * Validate against a hardware manifest that is already parsed, for example with
     * {@link HardwareManifestJsonHelper#fromJson(String)}.
     * @param certificate the certificate being validated
     * @param manifest components and platform identifiers the platform reported
     * @return the outcome and every problem found
     */
    public ComponentValidationResult validateDetailed(PlatformCertificate certificate, HardwareManifestJsonHelper manifest) {
        return validateDetailed(certificate, manifest, matcher(null));
    }

    private ComponentValidationResult validateDetailed(PlatformCertificate certificate, HardwareManifestJsonHelper manifest,
                                                       ComponentMatcher matcher) {
        IssueLog issues = new IssueLog(log);
        if (manifest == null) {
            issues.warn("Components manifest was not provided or could not be read.");
            return ComponentValidationResult.failed(issues.issues());
        }
        boolean previousCertificatesProvided = hasPreviousCertificates();
        if (certificate.requiresPreviousPlatformCertificates() && !previousCertificatesProvided) {
            issues.warn("Component validation for delta or rebase certificates requires previous platform certificates (--prev-pcert).");
            return ComponentValidationResult.failed(issues.issues());
        }

        boolean platformIdentifiersChecked = Optional.ofNullable(manifest.platformTraits())
                .filter(traits -> !traits.isEmpty())
                .isPresent();
        if (!platformIdentifiersChecked) {
            log.info("The platform reported no platform identifiers; the certificate's platform identifiers were not checked.");
        }
        boolean platformIdentifiersOk = comparePlatformIdentifiers(
                manifest.platformTraits(),
                SubjectAlternativeNameHelper.extractPlatformTraits(
                        certificate.subjectAlternativeNames(), certificate.resolvedSpecVersion()),
                matcher, issues);
        List<TraitMap> expected = normalizeExpected(
                manifest.pcV1(), manifest.pcV2(), manifest.pcV3(),
                certificate.hasAttribute(TCGObjectIdentifier.tcgAtPlatformConfigurationV1),
                certificate.hasAttribute(TCGObjectIdentifier.tcgAtPlatformConfigurationV2));
        PlatformConfigurationV3 actual = certificate.canonicalizedPlatformConfigurationV3();
        MaterializationResult materialized = materializeWithPrevious(certificate, actual, matcher);
        issues.addAll(materialized.issues());
        boolean chainOk = !previousCertificatesProvided || materialized.configuration().isPresent();

        Optional<ComponentValidationReport> comparison = materialized.configuration()
                .map(configuration -> ComponentValidator.compareComponents(expected,
                        PlatformConfigurationNormalizer.componentsForValidation(configuration), matcher,
                        allowUncertifiedComponents));
        comparison.filter(report -> !report.ok()).ifPresent(report -> {
            log.warning("Component validation issues:" + System.lineSeparator() + report.detail());
            issues.addAll(report.issues());
        });
        boolean ok = platformIdentifiersOk && chainOk && comparison.map(ComponentValidationReport::ok).orElse(false);
        return new ComponentValidationResult(ok, platformIdentifiersOk, platformIdentifiersChecked, issues.issues(), comparison,
                materialized.configuration());
    }

    private ComponentMatcher matcher(String matcherName) {
        return Optional.ofNullable(componentMatcher).orElseGet(() -> ComponentMatcher.named(matcherName));
    }

    private boolean comparePlatformIdentifiers(
            TraitMap expected,
            TraitMap actual,
            ComponentMatcher matcher,
            IssueLog issues) {
        if (expected == null || expected.isEmpty()) {
            return true;
        }
        boolean matches = actual != null && !actual.isEmpty()
                && matcher.covers(expected, actual);
        if (!matches) {
            issues.warn("The certificate's platform identifiers do not include those the platform reported; reported="
                    + expected + ", certificate=" + actual);
        }
        return matches;
    }

    private List<TraitMap> normalizeExpected(
            PlatformConfiguration expectV1,
            PlatformConfigurationV2 expectV2,
            PlatformConfigurationV3 expectV3,
            boolean requireV1Compatibility,
            boolean requireV2Compatibility) {
        return tryV1Compat(expectV1, expectV3, requireV1Compatibility)
                .or(() -> tryV2Compat(expectV3, requireV2Compatibility))
                .or(() -> tryDirect(expectV3, expectV2, expectV1))
                .orElse(List.of());
    }

    private Optional<List<TraitMap>> tryV1Compat(
            PlatformConfiguration expectV1,
            PlatformConfigurationV3 expectV3,
            boolean required) {
        if (!required) return Optional.empty();
        if (PlatformConfigurationNormalizer.hasContent(expectV1)) {
            return Optional.of(PlatformConfigurationNormalizer.componentsForValidation(expectV1));
        }
        return Optional.ofNullable(expectV3)
                .filter(PlatformConfigurationNormalizer::hasContent)
                .map(PlatformConfigurationNormalizer::toV1)
                .map(PlatformConfigurationNormalizer::componentsForValidation);
    }

    private Optional<List<TraitMap>> tryV2Compat(PlatformConfigurationV3 expectV3, boolean required) {
        if (!required) return Optional.empty();
        return Optional.ofNullable(expectV3)
                .filter(PlatformConfigurationNormalizer::hasContent)
                .map(PlatformConfigurationNormalizer::toV2)
                .map(PlatformConfigurationNormalizer::componentsForValidation);
    }

    private Optional<List<TraitMap>> tryDirect(
            PlatformConfigurationV3 expectV3,
            PlatformConfigurationV2 expectV2,
            PlatformConfiguration expectV1) {
        return Optional.ofNullable(expectV3)
                .filter(PlatformConfigurationNormalizer::hasContent)
                .map(PlatformConfigurationNormalizer::componentsForValidation)
                .or(() -> Optional.ofNullable(expectV2)
                        .filter(PlatformConfigurationNormalizer::hasContent)
                        .map(PlatformConfigurationNormalizer::componentsForValidation))
                .or(() -> Optional.ofNullable(expectV1)
                        .filter(PlatformConfigurationNormalizer::hasContent)
                        .map(PlatformConfigurationNormalizer::componentsForValidation));
    }

    private MaterializationResult materializeWithPrevious(
            PlatformCertificate certificate,
            PlatformConfigurationV3 current,
            ComponentMatcher matcher) {
        return PreviousPlatformCertificateValidator.builder()
                .previousPlatformCertificates(previousPlatformCertificates)
                .previousCertificates(previousCertificates)
                .issuerCertificate(issuerCertificate)
                .issuerCandidates(issuerCandidates)
                .trustAnchors(trustAnchors)
                .clock(Clock.fixed(clock.instant(), ZoneOffset.UTC))
                .validityPolicy(validityPolicy)
                .algorithmPreferences(algorithmPreferences)
                .matcher(matcher)
                .build()
                .materializeDetailed(certificate, current);
    }

    private boolean hasPreviousCertificates() {
        return !Optional.ofNullable(previousPlatformCertificates)
                        .orElse(List.of())
                        .isEmpty()
                || !Optional.ofNullable(previousCertificates)
                        .orElse(List.of())
                        .isEmpty();
    }
}
