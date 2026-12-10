package paccor.validator;

import lombok.Builder;

/**
 * Aggregates the independent results produced by validation.
 *
 * @param signatureOk current certificate's signature verified with the supplied signer
 * @param trustOk issuer path accepted, or trust checking was not requested
 * @param crlOk current certificate passed CRL checking, or CRL checking was not requested
 * @param specificationOk certificate specification checks passed
 * @param componentsOk component matching and previous-certificate materialization passed, or were skipped
 * @param validityOk current certificate and signer windows accepted, or was skipped
 * @param algorithmsOk the certificate's and its path's signature algorithms are accepted, or the algorithm policy does
 *                     not enforce the list
 */
@Builder
public record ValidationReport(
        boolean signatureOk,
        boolean trustOk,
        boolean crlOk,
        boolean specificationOk,
        boolean componentsOk,
        boolean validityOk,
        boolean algorithmsOk) {
    /**
     * Retains the default, non-enforcing policy for existing library callers.
     * @param signatureOk whether the signature verified
     * @param trustOk whether the issuer chains to a trust anchor
     * @param crlOk whether no certificate in the chain is revoked
     * @param specificationOk whether the certificate follows the specification it declares
     * @param componentsOk whether the components match
     */
    public ValidationReport(boolean signatureOk, boolean trustOk, boolean crlOk,
                            boolean specificationOk, boolean componentsOk) {
        this(signatureOk, trustOk, crlOk, specificationOk, componentsOk, true, true);
    }

    /**
     * Creates a report of six checks; the algorithm check passes.
     * @param signatureOk whether the signature verified
     * @param trustOk whether the issuer chains to a trust anchor
     * @param crlOk whether no certificate in the chain is revoked
     * @param specificationOk whether the certificate follows the specification it declares
     * @param componentsOk whether the components match
     * @param validityOk whether the certificates are within their validity windows
     */
    public ValidationReport(boolean signatureOk, boolean trustOk, boolean crlOk,
                            boolean specificationOk, boolean componentsOk, boolean validityOk) {
        this(signatureOk, trustOk, crlOk, specificationOk, componentsOk, validityOk, true);
    }

    /**
     * Keeps omitted validity and algorithm policies compatible with the five-check report.
     */
    public static class ValidationReportBuilder {

        /**
         * Creates an empty builder. Start with {@code ValidationReport.builder()}.
         */
        ValidationReportBuilder() {
        }

        private boolean validityOk = true;
        private boolean algorithmsOk = true;
    }

    /**
     * Whether every check passed.
     * @return true if the certificate passed validation
     */
    public boolean ok() {
        return signatureOk && trustOk && crlOk && specificationOk && componentsOk && validityOk && algorithmsOk;
    }
}
