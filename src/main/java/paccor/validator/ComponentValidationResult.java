package paccor.validator;

import java.util.List;
import java.util.Optional;
import paccor.tcg.credential.PlatformConfigurationV3;

/**
 * Outcome of component validation for one platform certificate.
 *
 * @param ok true if platform identifiers matched, any previous certificate chain applied, and every component paired
 * @param platformIdentifiersOk true if the certificate's platform identifiers include those the platform reported, or
 *                              if the platform reported none (see {@code platformIdentifiersChecked})
 * @param platformIdentifiersChecked false if the platform reported no platform identifiers, so none were compared
 * @param issues every problem found, in the order found
 * @param comparison the component comparison; empty if validation stopped before comparing
 * @param materialized the certificate's platform configuration after previous certificates were applied; empty if
 *                     it could not be produced
 */
public record ComponentValidationResult(
        boolean ok,
        boolean platformIdentifiersOk,
        boolean platformIdentifiersChecked,
        List<String> issues,
        Optional<ComponentValidationReport> comparison,
        Optional<PlatformConfigurationV3> materialized) {
    /**
     * Copies the issues and flattens nested optionals, so the result cannot change after it is made.
     */
    public ComponentValidationResult {
        issues = List.copyOf(Optional.ofNullable(issues).orElse(List.of()));
        comparison = Optional.ofNullable(comparison).flatMap(value -> value);
        materialized = Optional.ofNullable(materialized).flatMap(value -> value);
    }

    static ComponentValidationResult failed(List<String> issues) {
        return new ComponentValidationResult(false, false, false, issues, Optional.empty(), Optional.empty());
    }
}
