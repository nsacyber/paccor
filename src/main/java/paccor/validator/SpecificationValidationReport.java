package paccor.validator;

import paccor.cert.CertSpecVersion;
import java.util.List;
import java.util.Optional;

/**
 * The result of checking a certificate against the TCG specification it declares.
 * @param ok whether the certificate meets the specification
 * @param actualSpecVersion the specification version the certificate's content follows
 * @param expectedSpecVersion the specification version it declares
 * @param issues the problems found
 */
public record SpecificationValidationReport(
        boolean ok,
        CertSpecVersion actualSpecVersion,
        CertSpecVersion expectedSpecVersion,
        List<String> issues) {
    /**
     * Copies the issues, so the report cannot change after it is made.
     */
    public SpecificationValidationReport {
        issues = List.copyOf(Optional.ofNullable(issues).orElse(List.of()));
    }

    /**
     * The issues, one per line.
     * @return the issues; empty if there are none
     */
    public String detail() {
        if (issues.isEmpty()) {
            return "";
        }
        return String.join(System.lineSeparator(), issues);
    }
}
