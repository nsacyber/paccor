package paccor.crypto;

import java.util.List;
import java.util.Optional;
import org.bouncycastle.cert.X509CertificateHolder;

/**
 * Outcome of building and validating a certificate path to a self-signed trust anchor.
 *
 * @param ok true if a path was found and passed validation
 * @param path the path from the starting certificate to the anchor, or the best attempt when validation failed;
 *             empty if no path was found
 * @param issues why the path was rejected; empty when {@code ok}
 * @param algorithmFindings links rejected because their signature algorithm is not accepted
 */
public record TrustPathResult(boolean ok, List<X509CertificateHolder> path, List<String> issues, List<String> algorithmFindings) {
    public TrustPathResult {
        path = List.copyOf(Optional.ofNullable(path)
                              .orElse(List.of()));
        issues = List.copyOf(Optional.ofNullable(issues)
                                .orElse(List.of()));
        algorithmFindings = List.copyOf(Optional.ofNullable(algorithmFindings)
                                .orElse(List.of()));
    }

    public TrustPathResult(boolean ok, List<X509CertificateHolder> path, List<String> issues) {
        this(ok, path, issues, List.of());
    }

    static TrustPathResult accepted(List<X509CertificateHolder> path) {
        return new TrustPathResult(true, path, List.of());
    }

    static TrustPathResult rejected(List<X509CertificateHolder> path, List<String> issues) {
        return new TrustPathResult(false, path, issues);
    }
}
