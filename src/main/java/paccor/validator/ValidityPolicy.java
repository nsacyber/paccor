package paccor.validator;

import java.util.Optional;

/**
 * Validity window enforcement choices. Observed notBefore/notAfter is always reported.
 * Does not affect CRL validation.
 */
public enum ValidityPolicy {
    /**
     * The default. Validity of the platform certificate, its signer, and previous platform certificates is reported
     * but not enforced. Certificates in a trust path must be within their validity windows.
     */
    INFORMATIONAL,
    /**
     * Every participating certificate must be within its validity window: the platform certificate, its signer,
     * previous platform certificates used in materialization, their signers, and every certificate in a trust path.
     */
    ENFORCED,
    /**
     * No validity window is enforced, including in trust paths. For callers whose policy accepts expired or
     * not-yet-valid certificates.
     */
    IGNORED;

    /**
     * Whether certificates paccor validates directly must be within their validity windows.
     * @return whether the platform certificate, its signer, and previous platform certificates must be within their
     *         validity windows
     */
    public boolean enforcesCertificates() {
        return this == ENFORCED;
    }

    /**
     * Whether certificates in a trust path must be within their validity windows.
     * @return whether certificates in a trust path must be within their validity windows
     */
    public boolean enforcesTrustPaths() {
        return this != IGNORED;
    }

    /**
     * The policy to use.
     * @param policy a configured policy, possibly null
     * @return the policy, or {@link #INFORMATIONAL} when none was configured
     */
    public static ValidityPolicy orDefault(ValidityPolicy policy) {
        return Optional.ofNullable(policy).orElse(INFORMATIONAL);
    }
}
