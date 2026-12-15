package paccor.validator;

import java.io.File;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Stream;
import lombok.Builder;
import lombok.extern.java.Log;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import paccor.cert.PlatformCertificate;
import paccor.crypto.AlgorithmPolicy;
import paccor.crypto.AlgorithmPreferences;
import paccor.crypto.CertificateValidity;
import paccor.crypto.IssuerCertificateChecker;
import paccor.crypto.RevocationChecker;
import paccor.crypto.TrustPathResult;
import paccor.json.HardwareManifestJsonHelper;

/**
 * Validation steps for platform certificates.
 */
@Log
public final class PlatformCertificateValidationService {
    private final X509CertificateHolder issuerCertificate;
    private final List<X509CertificateHolder> issuerCandidates;
    private final List<X509CertificateHolder> trustAnchors;
    private final List<X509CRLHolder> crls;
    private final List<File> previousPlatformCertificates;
    private final List<PlatformCertificate> previousCertificates;
    private final File componentsJson;
    private final HardwareManifestJsonHelper componentsManifest;
    private final String componentMatcherName;
    private final ComponentMatcher componentMatcher;
    private final boolean skipComponentValidation;
    private final boolean allowUncertifiedComponents;
    private final ValidityPolicy validityPolicy;
    private final AlgorithmPreferences algorithmPreferences;
    private final boolean checkTrust;
    private final boolean checkRevocation;
    private final Clock clock;

    /**
     * Configure using {@link #builder()}. Omitted lists are empty, the clock defaults to
     * {@link Clock#systemUTC()}, and the validity policy defaults to {@link ValidityPolicy#INFORMATIONAL}.
     *
     * @param issuerCertificate signer of the current certificate. Tried before the issuer candidates
     * @param issuerCandidates possible signers of the current and previous certificates. For cases where
     *                         there are multiple candidates; the first whose key verifies the signature is used
     * @param trustAnchors supplied root anchors and intermediate CA certificates
     * @param crls supplied CRLs for the current certificate
     * @param previousPlatformCertificates previous platform certificate files available for materialization
     * @param previousCertificates platform certificates that are already parsed, available for materialization
     * @param componentsJson expected component hardware manifest file
     * @param componentsManifest expected component hardware manifest that is already parsed
     * @param componentMatcherName matcher name, defaulting to NORMALIZED; an unknown name fails
     * @param componentMatcher configured matcher, for example from {@link ComponentMatcher#configure()}; takes
     *                         precedence over componentMatcherName
     * @param skipComponentValidation bypass component checks
     * @param allowUncertifiedComponents accept components the platform reports that the certificate does not list;
     *                                   every certificate component must still be found on the platform
     * @param validityPolicy how validity affects acceptance; defaults to {@link ValidityPolicy#INFORMATIONAL}
     * @param algorithmPreferences accepted signature algorithms for the certificate, its trust path and previous
     *                             certificates
     * @param checkTrust request a trust check even if the supplied trust list is empty
     * @param checkRevocation request a CRL check even if the supplied CRL list is empty
     * @param clock source of the evaluation instant
     * @throws IllegalArgumentException if both manifest inputs are given, or a manifest is combined with
     *                                  skipComponentValidation
     */
    @Builder
    private PlatformCertificateValidationService(
            X509CertificateHolder issuerCertificate, List<X509CertificateHolder> issuerCandidates,
            List<X509CertificateHolder> trustAnchors, List<X509CRLHolder> crls,
            List<File> previousPlatformCertificates, List<PlatformCertificate> previousCertificates,
            File componentsJson, HardwareManifestJsonHelper componentsManifest,
            String componentMatcherName, ComponentMatcher componentMatcher, boolean skipComponentValidation,
            boolean allowUncertifiedComponents, ValidityPolicy validityPolicy, AlgorithmPreferences algorithmPreferences, boolean checkTrust,
            boolean checkRevocation, Clock clock) {
        if (skipComponentValidation && (componentsJson != null || componentsManifest != null)) {
            throw new IllegalArgumentException("skipComponentValidation cannot be combined with componentsJson or componentsManifest.");
        }
        if (componentsJson != null && componentsManifest != null) {
            throw new IllegalArgumentException("Supply componentsJson or componentsManifest, not both.");
        }
        this.issuerCertificate = issuerCertificate;
        this.issuerCandidates = copy(issuerCandidates);
        this.trustAnchors = copy(trustAnchors);
        this.crls = copy(crls);
        this.previousPlatformCertificates = copy(previousPlatformCertificates);
        this.previousCertificates = copy(previousCertificates);
        this.componentsJson = componentsJson;
        this.componentsManifest = componentsManifest;
        if (componentMatcher == null) {
            ComponentMatcher.named(componentMatcherName);
        }
        this.componentMatcherName = componentMatcherName;
        this.componentMatcher = componentMatcher;
        this.skipComponentValidation = skipComponentValidation;
        this.allowUncertifiedComponents = allowUncertifiedComponents;
        this.validityPolicy = ValidityPolicy.orDefault(validityPolicy);
        this.algorithmPreferences = Optional.ofNullable(algorithmPreferences)
                .orElseGet(() -> AlgorithmPreferences.defaults(AlgorithmPolicy.INFORMATIONAL));
        this.checkTrust = checkTrust || !this.trustAnchors.isEmpty();
        this.checkRevocation = checkRevocation || !this.crls.isEmpty();
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    private static <T> List<T> copy(List<T> values) {
        return Optional.ofNullable(values)
                .map(list -> list.stream().filter(Objects::nonNull).toList())
                .orElse(List.of());
    }

    /**
     * Validate with the configured policy, without CLI output or exit codes.
     * @param certificate parsed platform certificate
     * @return independent acceptance results and their overall conjunction
     */
    public ValidationReport validate(PlatformCertificate certificate) {
        return validateDetailed(certificate).report();
    }

    /**
     * Validate the validity status, specification details, and the reasons for any failure.
     * This performs the same checks as {@link #validate(PlatformCertificate)} exactly once.
     * @param certificate parsed platform certificate
     * @return report with details for diagnostics and presentation
     */
    public Result validateDetailed(PlatformCertificate certificate) {
        Objects.requireNonNull(certificate, "certificate");
        Instant evaluationTime = clock.instant();
        Clock evaluationClock = Clock.fixed(evaluationTime, ZoneOffset.UTC);
        IssuerCertificateChecker issuerChecker = new IssuerCertificateChecker(evaluationClock, validityPolicy.enforcesTrustPaths(), algorithmPreferences);
        IssuerCertificateChecker signatureChecker = new IssuerCertificateChecker(evaluationClock, validityPolicy.enforcesTrustPaths(),
                algorithmPreferences.withPolicy(AlgorithmPolicy.IGNORED));
        RevocationChecker revocationChecker = new RevocationChecker(evaluationClock);
        List<String> issues = new ArrayList<>();

        Optional<X509CertificateHolder> signer = Optional.ofNullable(issuerCertificate)
                .filter(issuer -> signatureChecker.validateSignature(certificate, issuer))
                .or(() -> signatureChecker.findSigner(certificate, issuerCandidates));
        Optional<X509CertificateHolder> reportedSigner = signer.or(() -> Optional.ofNullable(issuerCertificate));
        if (signer.isEmpty()) {
            issues.add(issuerCertificate == null && issuerCandidates.isEmpty()
                    ? "No issuer certificate was supplied."
                    : "The certificate signature did not verify with any supplied issuer certificate.");
        }

        CertificateValidity platformValidity = CertificateValidity.at(certificate, evaluationTime);
        Optional<CertificateValidity> signerValidity = reportedSigner.map(issuer -> CertificateValidity.at(issuer, evaluationTime));

        Optional<TrustPathResult> trust = Optional.of(checkTrust)
                .filter(requested -> requested)
                .map(requested -> reportedSigner
                        .map(issuer -> issuerChecker.validateTrustPathDetailed(issuer, trustAnchors))
                        .orElseGet(() -> new TrustPathResult(false, List.of(), List.of("No issuer certificate to start a trust path."))));
        trust.ifPresent(result -> issues.addAll(result.issues()));
        boolean trustOk = trust.map(TrustPathResult::ok).orElse(true);

        boolean crlOk = !checkRevocation || reportedSigner
                .map(issuer -> revocationChecker.validate(certificate, issuer, crls))
                .orElse(false);
        if (!crlOk) {
            issues.add("CRL validation failed for the certificate.");
        }

        SpecificationValidationReport specification = SpecificationValidator.validate(certificate);
        issues.addAll(specification.issues());

        Optional<ComponentValidationResult> components = skipComponentValidation
                ? Optional.empty()
                : Optional.of(validateComponents(certificate, signer, evaluationClock));
        components.ifPresent(result -> issues.addAll(result.issues()));
        boolean componentsOk = components.map(ComponentValidationResult::ok).orElse(true);

        List<String> algorithmFindings = algorithmFindings(certificate, trust);
        algorithmFindings.forEach(log::warning);
        boolean algorithmsOk = algorithmPreferences.policy() != AlgorithmPolicy.ENFORCED || algorithmFindings.isEmpty();
        if (!algorithmsOk) {
            issues.addAll(algorithmFindings);
        }

        boolean validityOk = !validityPolicy.enforcesCertificates() || (platformValidity == CertificateValidity.OK
                && signerValidity.filter(validity -> validity == CertificateValidity.OK).isPresent());
        if (!validityOk) {
            issues.add("Validity enforced: platform certificate " + platformValidity + ", signer "
                    + signerValidity.map(Enum::name).orElse("not supplied") + " as of " + evaluationTime + ".");
        }

        ValidationReport report = ValidationReport.builder()
                .signatureOk(signer.isPresent())
                .trustOk(trustOk)
                .crlOk(crlOk)
                .specificationOk(specification.ok())
                .componentsOk(componentsOk)
                .validityOk(validityOk)
                .algorithmsOk(algorithmsOk)
                .build();
        return new Result(report, evaluationTime, platformValidity, signerValidity,
                specification, checkTrust, checkRevocation, signer, trust, components, algorithmFindings, issues);
    }

    /**
     * Signature algorithms outside the accepted list: the current certificate's, and those of the certificates in its
     * trust path except self-signed anchors, whose own signatures are not relied on.
     */
    private List<String> algorithmFindings(PlatformCertificate certificate, Optional<TrustPathResult> trust) {
        Stream<Optional<String>> current = Stream.of(
                algorithmPreferences.check(certificate.extractSignatureAlgorithm(), "The platform certificate signature"));
        Stream<Optional<String>> path = trust.map(TrustPathResult::path).orElse(List.of()).stream()
                .filter(link -> !link.getSubject().equals(link.getIssuer()))
                .map(link -> algorithmPreferences.check(link.getSignatureAlgorithm(), "The signature of " + link.getSubject()));
        Stream<Optional<String>> rejectedLinks = trust.map(TrustPathResult::algorithmFindings).orElse(List.of()).stream().map(Optional::of);
        return Stream.of(current, path, rejectedLinks).flatMap(findings -> findings).flatMap(Optional::stream).distinct().toList();
    }

    private ComponentValidationResult validateComponents(PlatformCertificate certificate,
                                                         Optional<X509CertificateHolder> signer, Clock evaluationClock) {
        ComponentValidationService service = ComponentValidationService.builder()
                .previousPlatformCertificates(previousPlatformCertificates)
                .previousCertificates(previousCertificates)
                .issuerCertificate(signer.orElse(issuerCertificate))
                .issuerCandidates(issuerCandidates)
                .trustAnchors(trustAnchors)
                .componentMatcher(componentMatcher)
                .allowUncertifiedComponents(allowUncertifiedComponents)
                .clock(evaluationClock)
                .validityPolicy(validityPolicy)
                .algorithmPreferences(algorithmPreferences)
                .build();
        return Optional.ofNullable(componentsManifest)
                .map(manifest -> service.validateDetailed(certificate, manifest))
                .or(() -> Optional.ofNullable(componentsJson)
                        .map(file -> service.validateDetailed(certificate, file, componentMatcherName)))
                .orElseGet(() -> ComponentValidationResult.failed(List.of("No components manifest was supplied.")));
    }

    /**
     * Details observed during a single validation. Validity statuses are observations, not
     * acceptance decisions: consult {@link Result#report()} for the configured policy's result.
     * Empty signer validity means that no signer was supplied. Unrequested trust/CRL checks
     * have true acceptance terms in the report; the checked flags distinguish them from passes.
     *
     * @param report acceptance results for the configured policy
     * @param evaluationTime single instant shared by all time-dependent checks
     * @param platformValidity observed validity window of the current platform certificate
     * @param signerValidity observed signer validity, empty when no signer was supplied
     * @param specification detailed specification check result
     * @param trustChecked whether issuer trust-path validation was requested
     * @param crlChecked whether CRL validation was requested
     * @param signer the issuer certificate whose key verified the signature, if any
     * @param trust the trust path result, when trust validation was requested
     * @param components the component validation result, unless component validation was skipped
     * @param algorithmFindings signature algorithms outside the accepted list, whether or not the policy enforces it
     * @param issues every problem found, across all checks, in the order checked
     */
    public record Result(
            ValidationReport report,
            Instant evaluationTime,
            CertificateValidity platformValidity,
            Optional<CertificateValidity> signerValidity,
            SpecificationValidationReport specification,
            boolean trustChecked,
            boolean crlChecked,
            Optional<X509CertificateHolder> signer,
            Optional<TrustPathResult> trust,
            Optional<ComponentValidationResult> components,
            List<String> algorithmFindings,
            List<String> issues) {
        /**
         * Copies the lists, so the result cannot change after it is made.
         */
        public Result {
            algorithmFindings = List.copyOf(Optional.ofNullable(algorithmFindings).orElse(List.of()));
            issues = List.copyOf(Optional.ofNullable(issues).orElse(List.of()));
        }
    }
}
