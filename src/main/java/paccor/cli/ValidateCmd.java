package paccor.cli;

import java.io.File;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.function.Predicate;
import java.util.stream.Stream;
import lombok.extern.java.Log;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;
import paccor.cert.PlatformCertificate;
import paccor.cli.pv.ReadableFileConverter;
import paccor.cli.pv.ReferenceTimeConverter;
import paccor.cli.pv.ValidityPolicyConverter;
import paccor.crypto.AlgorithmPolicy;
import paccor.crypto.AlgorithmPreferences;
import paccor.crypto.CertificateValidity;
import paccor.io.EncodedObjectReader;
import paccor.tcg.credential.OidNames;
import paccor.validator.ComponentMatcher;
import paccor.validator.PlatformCertificateValidationService;
import paccor.validator.SpecificationValidationReport;
import paccor.validator.ValidationReport;
import paccor.validator.ValidityPolicy;

/**
 * The {@code validate} command: checks a platform certificate's signature, trust path, revocation, specification,
 * validity, algorithms and components.
 */
@Log
@Command(name = "validate", mixinStandardHelpOptions = true, description = {
        "Validate a platform certificate.",
        "Exits 0 only when signature and component validation pass. Profile checks always run, and trust-anchor and CRL checks run when their inputs are given.",
        "Validity windows are informational unless " + CliOptionNames.VALIDITY_POLICY_LONG + " ENFORCED is given.",
        "Signature algorithms outside the accepted lists are reported unless " + CliOptionNames.ALGORITHM_POLICY_LONG + " ENFORCED is given.",
        "Use " + CliOptionNames.SKIP_COMPONENT_VALIDATION_LONG + " to validate without a components file."})
public class ValidateCmd implements Callable<Integer>, HasCommonOptions {

    /**
     * Creates the command; picocli sets its options from the command line.
     */
    public ValidateCmd() {
    }

    @Mixin private CommonOptions common;
    @Mixin private AlgorithmOptions algorithmOptions;

    @Option(names = { CliOptionNames.PLATFORM_CERT_FILE_SHORT, CliOptionNames.X509V2_ATTR_CERT_LONG/*backwards compatibility*/, CliOptionNames.PKC_PLATFORM_CERT_LONG }, description = "Platform certificate file", required = true, converter = ReadableFileConverter.class)
    private File platformCertFile;
    @Option(names = { CliOptionNames.ISSUER_CERT_SHORT, CliOptionNames.ISSUER_CERT_LONG, CliOptionNames.PUBLIC_KEY_CERT_LONG/*backwards compatibility*/ }, description = "Signer certificate file", converter = ReadableFileConverter.class)
    private File signerFile;
    @Option(names = { CliOptionNames.COMPONENTS_JSON_SHORT, CliOptionNames.COMPONENTS_JSON_LONG }, description = "Components JSON to verify against the certificate components. Required unless " + CliOptionNames.SKIP_COMPONENT_VALIDATION_LONG + " is given.", converter = ReadableFileConverter.class)
    private File componentsJson;
    @Option(names = CliOptionNames.SKIP_COMPONENT_VALIDATION_LONG, description = "Do not validate components. The exit code then reflects the remaining checks only.")
    private boolean skipComponentValidation;
    @Option(names = CliOptionNames.COMPONENT_MATCHER_LONG, description = "Component matcher: NORMALIZED (default) or RAW")
    private String componentMatcherName;
    @Option(names = CliOptionNames.IGNORE_TRAIT_CATEGORY_LONG, paramLabel = "CATEGORY", description = "Leave a component trait category out of component matching, as if it were absent on both sides. Give the TCG constant name (e.g. tcgTrCatComponentRevision) or the dotted OID. Repeatable. Class, manufacturer, and model cannot be ignored.")
    private List<String> ignoredTraitCategories;
    @Option(names = CliOptionNames.IGNORE_PCIE_VPD_LONG, description = "Leave the VPD segment out of PCIe component manufacturer, model, and serial values during component matching.")
    private boolean ignorePcieVpd;
    @Option(names = CliOptionNames.ALLOW_UNCERTIFIED_COMPONENTS_LONG, description = "Accept components the platform reports that the certificate does not list. Every certificate component must still be found on the platform.")
    private boolean allowUncertifiedComponents;
    @Option(names = CliOptionNames.PREV_PCERT_LONG, description = "Previous platform certificate file(s). Repeatable. Globs allowed.")
    private List<String> previousPlatformCertsList;
    @Option(names = CliOptionNames.TRUST_ANCHOR_LONG, description = "Trust anchor(s) and intermediate CA certificates. Repeatable. Globs allowed. If provided, the issuer cert must be self-signed or chain to a self-signed trust anchor. Previous platform certificates may be signed by --issuer-cert or by any certificate given here that chains to a self-signed anchor.")
    private List<String> trustAnchorList;
    @Option(names = CliOptionNames.CRL_LONG, description = "CRL file(s) for revocation checking. Repeatable. Globs allowed.")
    private List<String> crlList;
    @Option(names = CliOptionNames.VALIDITY_POLICY_LONG, paramLabel = "POLICY", defaultValue = "INFORMATIONAL", converter = ValidityPolicyConverter.class, description = {
            "How validity windows affect the result: ${COMPLETION-CANDIDATES} (default: ${DEFAULT-VALUE}).",
            "INFORMATIONAL reports the validity of the platform certificate, its signer, and previous certificates without enforcing it; trust paths must be valid.",
            "ENFORCED also requires the platform certificate, previous certificates used in materialization, and their signers to be valid.",
            "IGNORED enforces no validity window, including in trust paths."})
    private ValidityPolicy validityPolicy;
    @Option(names = CliOptionNames.REFERENCE_TIME_LONG, paramLabel = "TIMESTAMP", converter = ReferenceTimeConverter.class, description = "Evaluation time for validity, issuer paths, and CRL freshness in RFC 3339 format (e.g. 2024-01-01T00:00:00Z). Default: current systemUTC time. Does not change " + CliOptionNames.VALIDITY_POLICY_LONG + ".")
    private Instant referenceTime;
    @Override
    public CommonOptions commonOptions() {
        return common;
    }

    @Override
    public Integer call() {
        if (skipComponentValidation && componentsJson != null) {
            common.printError(CliOptionNames.SKIP_COMPONENT_VALIDATION_LONG + " cannot be combined with " + CliOptionNames.COMPONENTS_JSON_LONG + ".");
            return ClientExitCodes.USAGE_ERROR.code();
        }
        List<String> unknownCategories = Optional.ofNullable(ignoredTraitCategories).orElse(List.of()).stream()
                .filter(category -> OidNames.fromName(category).isEmpty())
                .toList();
        if (!unknownCategories.isEmpty()) {
            common.printError("Unknown trait category for " + CliOptionNames.IGNORE_TRAIT_CATEGORY_LONG + ": "
                    + String.join(", ", unknownCategories));
            return ClientExitCodes.USAGE_ERROR.code();
        }
        Optional<ComponentMatcher> matcher;
        try {
            matcher = configuredMatcher();
        } catch (IllegalArgumentException e) {
            common.printError(e.getMessage());
            return ClientExitCodes.USAGE_ERROR.code();
        }
        AlgorithmPreferences algorithms;
        try {
            algorithms = algorithmOptions.preferences(AlgorithmPolicy.INFORMATIONAL);
        } catch (IllegalArgumentException e) {
            common.printError(e.getMessage());
            return ClientExitCodes.USAGE_ERROR.code();
        }
        List<String> unreadable = Stream.concat(
                        unreadableFiles(CliOptionNames.TRUST_ANCHOR_LONG, trustAnchorList,
                                file -> !EncodedObjectReader.certificates(List.of(file)).isEmpty(), "certificate"),
                        unreadableFiles(CliOptionNames.CRL_LONG, crlList,
                                file -> !EncodedObjectReader.crls(List.of(file)).isEmpty(), "CRL"))
                .toList();
        if (!unreadable.isEmpty()) {
            unreadable.forEach(common::printError);
            return ClientExitCodes.USAGE_ERROR.code();
        }
        PlatformCertificate certificate = PlatformCertificate.load(platformCertFile);
        if (certificate == null) {
            common.printError("Could not read platform certificate provided.");
            return reportOverall(false, ClientExitCodes.USAGE_ERROR).code();
        }

        boolean checkTrust = trustAnchorList != null && !trustAnchorList.isEmpty();
        boolean checkCrl = crlList != null && !crlList.isEmpty();
        PlatformCertificateValidationService.Result result = PlatformCertificateValidationService.builder()
                .issuerCertificate(Optional.ofNullable(signerFile).flatMap(EncodedObjectReader::certificate).orElse(null))
                .trustAnchors(EncodedObjectReader.certificates(GlobFileResolver.resolve(trustAnchorList)))
                .crls(EncodedObjectReader.crls(GlobFileResolver.resolve(crlList)))
                .previousPlatformCertificates(skipComponentValidation ? List.of()
                        : GlobFileResolver.resolve(previousPlatformCertsList))
                .componentsJson(componentsJson)
                .componentMatcherName(componentMatcherName)
                .componentMatcher(matcher.orElse(null))
                .skipComponentValidation(skipComponentValidation)
                .allowUncertifiedComponents(allowUncertifiedComponents)
                .validityPolicy(validityPolicy)
                .algorithmPreferences(algorithms)
                .checkTrust(checkTrust)
                .checkRevocation(checkCrl)
                .clock(referenceTime == null ? Clock.systemUTC() : Clock.fixed(referenceTime, ZoneOffset.UTC))
                .build()
                .validateDetailed(certificate);
        ValidationReport report = result.report();
        reportValidity("Platform certificate", result.platformValidity(), result.evaluationTime(),
                validityPolicy.enforcesCertificates());
        result.signerValidity().ifPresent(validity -> reportValidity("Signer certificate", validity, result.evaluationTime(),
                validityPolicy.enforcesCertificates() || (result.trustChecked() && validityPolicy.enforcesTrustPaths())));
        reportSignature(report.signatureOk());
        reportAlgorithms(result.algorithmFindings(), algorithms.policy());
        if (result.trustChecked()) reportTrust(report.trustOk());
        if (result.crlChecked()) reportCrl(report.crlOk());
        reportSpecification(result.specification());
        if (skipComponentValidation) {
            common.printInfo("Component validation: SKIPPED (user requested to bypass)");
        } else if (componentsJson == null) {
            common.printInfo("Component validation: FAILED (" + CliOptionNames.COMPONENTS_JSON_LONG + " not provided)");
        } else {
            reportComponents(report.componentsOk());
        }
        return reportOverall(report.ok()).code();
    }

    private void reportValidity(String scope, CertificateValidity validity, Instant evaluationTime, boolean enforced) {
        common.printInfo(scope + " validity: " + validity + " as of " + evaluationTime
                + (enforced ? " (enforced)" : " (not enforced)"));
    }

    private void reportSignature(boolean ok) {
        common.printInfo("Signature validation: " + (ok ? "OK" : "FAILED"));
    }
    private void reportAlgorithms(List<String> findings, AlgorithmPolicy policy) {
        if (policy == AlgorithmPolicy.IGNORED) return;
        boolean enforced = policy == AlgorithmPolicy.ENFORCED;
        common.printInfo("Algorithm check: " + (findings.isEmpty() ? "OK" : (enforced ? "FAILED" : "NOT ACCEPTED"))
                + (enforced ? " (enforced)" : " (not enforced)"));
    }
    private void reportTrust(boolean ok) {
        common.printInfo("Trust-anchor validation: " + (ok ? "OK" : "FAILED"));
    }
    private void reportCrl(boolean ok) {
        common.printInfo("CRL validation: " + (ok ? "OK" : "FAILED"));
    }
    private void reportComponents(boolean ok) {
        common.printInfo("Component validation: " + (ok ? "OK" : "FAILED"));
    }
    private void reportSpecification(SpecificationValidationReport report) {
        if (!report.ok() && !report.detail().isBlank()) {
            log.fine(report.detail());
        }
        common.printInfo("Specification validation: " + (report.ok() ? "OK" : "FAILED"));
    }
    private ClientExitCodes reportOverall(boolean ok) {
        return reportOverall(ok, ok ? ClientExitCodes.SUCCESS : ClientExitCodes.VALIDATION_FAILED);
    }
    private ClientExitCodes reportOverall(boolean ok, ClientExitCodes exitCode) {
        common.printInfo("Platform Certificate validation: " + (ok ? "OK" : "FAILED"));
        return exitCode;
    }

    /**
     * @return a matcher built from the matcher name and the ignore options, or empty when no ignore option was
     *         given so the named matcher is used as is
     * @throws IllegalArgumentException if the matcher name is unknown or an identity category is ignored
     */
    private Optional<ComponentMatcher> configuredMatcher() {
        ComponentMatcher named = resolveMatcher(componentMatcherName);
        List<ASN1ObjectIdentifier> categories = Optional.ofNullable(ignoredTraitCategories)
                                                        .orElse(List.of())
                                                        .stream()
                .flatMap(category -> OidNames.fromName(category).stream())
                .toList();
        categories.stream()
                .filter(category -> OidNames.name(category).isEmpty())
                .forEach(category -> log.warning(CliOptionNames.IGNORE_TRAIT_CATEGORY_LONG + " " + category.getId()
                        + " is not a known TCG trait category; check the OID."));
        if (categories.isEmpty() && !ignorePcieVpd) {
            return Optional.empty();
        }
        return Optional.of(ComponentMatcher.configure()
                .raw(named == ComponentMatcher.RAW)
                .ignoredCategories(categories)
                .ignorePcieVpd(ignorePcieVpd)
                .build());
    }

    /**
     * List unreadable files.
     * @param option the option
     * @param specifications the paths and globs given
     * @param readable whether a file yields what the option needs
     * @param kind what the option needs, such as CRL
     * @return a message for each problem
     */
    private static Stream<String> unreadableFiles(String option, List<String> specifications, Predicate<File> readable, String kind) {
        return Optional.ofNullable(specifications).orElse(List.of()).stream()
                .filter(specification -> specification != null && !specification.isBlank())
                .flatMap(specification -> GlobFileResolver.resolve(List.of(specification)).stream())
                .filter(file -> !file.isDirectory())
                .filter(readable.negate())
                .map(file -> option + " " + file + " holds no " + kind + " that can be read.");
    }

    /**
     * The default component matcher.
     * @return the NORMALIZED matcher
     */
    public static ComponentMatcher resolveMatcher() {
        return resolveMatcher("NORMALIZED");
    }

    /**
     * The component matcher with a name, ignoring case: NORMALIZED (also DEFAULT and PCI_AWARE) or RAW (also STRICT).
     * @param componentMatcherName the name; null for the default
     * @return the matcher
     * @throws IllegalArgumentException for an unknown name
     */
    public static ComponentMatcher resolveMatcher(String componentMatcherName) {
        return ComponentMatcher.named(componentMatcherName);
    }
}
