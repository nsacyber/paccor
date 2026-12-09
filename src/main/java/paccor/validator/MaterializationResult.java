package paccor.validator;

import java.util.List;
import java.util.Optional;
import paccor.tcg.credential.PlatformConfigurationV3;

/**
 * Outcome of applying previous platform certificates to the certificate being validated.
 *
 * @param configuration the platform configuration after the base, rebases, and deltas were applied; empty if the
 *                      chain could not be applied
 * @param issues why previous certificates were rejected or why the chain could not be applied
 */
public record MaterializationResult(Optional<PlatformConfigurationV3> configuration, List<String> issues) {
    /**
     * Copies the issues and flattens a nested optional, so the result cannot change after it is made.
     */
    public MaterializationResult {
        configuration = Optional.ofNullable(configuration).flatMap(value -> value);
        issues = List.copyOf(Optional.ofNullable(issues).orElse(List.of()));
    }
}
