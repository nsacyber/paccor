package paccor.validator;

import java.io.File;
import java.time.Clock;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Stream;
import lombok.Builder;
import lombok.extern.java.Log;
import org.bouncycastle.cert.X509CertificateHolder;
import paccor.cert.PlatformCertificate;
import paccor.crypto.CertificateValidity;
import paccor.crypto.IssuerCertificateChecker;
import paccor.tcg.credential.PlatformConfigurationV3;

/**
 * Loads previous platform certificates and keeps only those that parse, are signed by a provided
 * issuer, issuer candidate, or trust anchor, and carry a platform configuration.
 */
@Builder
@Log
final class PreviousCertificateLoader {
    private final X509CertificateHolder issuerCertificate;
    private final List<X509CertificateHolder> issuerCandidates;
    private final List<X509CertificateHolder> trustAnchors;
    @Builder.Default private final Clock clock = Clock.systemUTC();
    @Builder.Default private final ValidityPolicy validityPolicy = ValidityPolicy.INFORMATIONAL;

    /**
     * A verified previous platform certificate and its canonical platform configuration.
     * @param certificate the previous platform certificate
     * @param configuration its platform configuration
     */
    record ResolvedPrevious(PlatformCertificate certificate, PlatformConfigurationV3 configuration) {}

    /**
     * @param source how to name the certificate in messages, such as "file /path/base.pem"
     * @param certificate the parsed certificate
     */
    private record LoadedPrevious(String source, PlatformCertificate certificate) {}

    List<ResolvedPrevious> load(List<File> files) {
        return load(files, List.of(), new IssueLog(log));
    }

    /**
     * @param files previous certificate files
     * @param certificates previous certificates that are already parsed
     * @param issues receives the reason each rejected certificate was dropped
     * @return the accepted previous certificates, files first
     */
    List<ResolvedPrevious> load(List<File> files, List<PlatformCertificate> certificates, IssueLog issues) {
        Stream<LoadedPrevious> fromFiles = Optional.ofNullable(files).orElse(List.of()).stream()
                .filter(file -> isReadable(file, issues))
                .flatMap(file -> parse(file, issues).stream());
        Stream<LoadedPrevious> parsed = Optional.ofNullable(certificates).orElse(List.of()).stream()
                .filter(Objects::nonNull)
                .map(certificate -> new LoadedPrevious("with serial " + certificate.serialNumber(), certificate));
        return Stream.concat(fromFiles, parsed)
                .filter(previous -> isSignatureValid(previous, issues))
                .flatMap(previous -> resolve(previous, issues).stream())
                .toList();
    }

    private boolean isReadable(File file, IssueLog issues) {
        if (file == null || !file.exists()) {
            issues.warn("Rejected previous platform certificate file " + file + ": file does not exist.");
            return false;
        }
        return true;
    }

    private Optional<LoadedPrevious> parse(File file, IssueLog issues) {
        Optional<LoadedPrevious> loaded = Optional.ofNullable(PlatformCertificate.loadSafe(file))
                .map(certificate -> new LoadedPrevious("file " + file, certificate));
        if (loaded.isEmpty()) {
            issues.warn("Rejected previous platform certificate file " + file + ": could not be parsed.");
        }
        return loaded;
    }

    private Optional<ResolvedPrevious> resolve(LoadedPrevious previous, IssueLog issues) {
        // A delta without a platform configuration attribute records no component changes.
        Optional<ResolvedPrevious> resolved = Optional.ofNullable(previous.certificate().canonicalizedPlatformConfigurationV3())
                .or(() -> Optional.of(previous.certificate())
                        .filter(PlatformCertificate::isDelta)
                        .map(delta -> PlatformConfigurationV3.builder().build()))
                .map(configuration -> new ResolvedPrevious(previous.certificate(), configuration));
        if (resolved.isEmpty()) {
            issues.warn("Rejected previous platform certificate " + previous.source()
                    + ": no supported platform configuration was found.");
        }
        return resolved;
    }

    private boolean isSignatureValid(LoadedPrevious previous, IssueLog issues) {
        IssuerCertificateChecker checker = new IssuerCertificateChecker(clock, policy().enforcesTrustPaths());
        boolean signed = candidateIssuers().stream()
                .anyMatch(issuer -> acceptsFromIssuer(previous.certificate(), issuer, checker));
        if (!signed) {
            issues.warn("Rejected previous platform certificate " + previous.source() + ": " + rejectionReason() + ".");
        }
        return signed;
    }

    private List<X509CertificateHolder> candidateIssuers() {
        return Stream.of(
                        Optional.ofNullable(issuerCertificate).stream(),
                        Optional.ofNullable(issuerCandidates).orElse(List.of()).stream(),
                        Optional.ofNullable(trustAnchors).orElse(List.of()).stream())
                .flatMap(candidates -> candidates)
                .filter(Objects::nonNull)
                .distinct()
                .toList();
    }

    private String rejectionReason() {
        return candidateIssuers().isEmpty()
                ? "no issuer certificate, issuer candidates, or trust anchors were configured"
                : "the previous certificate signature did not verify with a configured issuer, "
                        + "or that issuer did not have a valid path to the configured trust anchors"
                        + (policy().enforcesCertificates() ? ", or its validity window did not contain " + clock.instant() : "");
    }

    private boolean acceptsFromIssuer(PlatformCertificate certificate, X509CertificateHolder issuer, IssuerCertificateChecker checker) {
        return (!policy().enforcesCertificates() || CertificateValidity.at(issuer, clock.instant()) == CertificateValidity.OK)
                && checker.validateSignature(certificate, issuer)
                && (trustAnchors == null || trustAnchors.isEmpty() || checker.validateTrustPath(issuer, trustAnchors));
    }

    private ValidityPolicy policy() {
        return ValidityPolicy.orDefault(validityPolicy);
    }
}
