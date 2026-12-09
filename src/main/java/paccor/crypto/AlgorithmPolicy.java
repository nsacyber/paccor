package paccor.crypto;

import java.util.Optional;

/**
 * How an {@link AlgorithmPreferences} list affects acceptance. Modeled on {@code ValidityPolicy}.
 */
public enum AlgorithmPolicy {
    /**
     * Algorithms outside the list are reported (logged and returned as findings) but accepted.
     */
    INFORMATIONAL,
    /**
     * Algorithms outside the list are rejected.
     */
    ENFORCED,
    /**
     * The list is not consulted.
     */
    IGNORED;

    /**
     * The policy to use.
     * @param policy a configured policy, possibly null
     * @param fallback the policy to use when none was configured
     * @return the policy, or the fallback
     */
    public static AlgorithmPolicy orDefault(AlgorithmPolicy policy, AlgorithmPolicy fallback) {
        return Optional.ofNullable(policy).orElse(fallback);
    }
}
