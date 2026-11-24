package paccor.validator;

import java.util.List;
import java.util.Optional;
import paccor.tcg.credential.PlatformConfigurationV3;

/**
 * Outcome of component validation for one platform certificate.
 *
 * @param ok true if platform identifiers matched, any previous certificate chain applied, and every component paired
 * @param platformIdentifiersOk true if the certificate's platform identifiers include those the platform reported
 * @param issues every problem found, in the order found
 * @param comparison the component comparison; empty if validation stopped before comparing
 * @param materialized the certificate's platform configuration after previous certificates were applied; empty if
 *                     it could not be produced
 */
public record ComponentValidationResult(
        boolean ok,
        boolean platformIdentifiersOk,
        List<String> issues,
        Optional<ComponentValidationReport> comparison,
        Optional<PlatformConfigurationV3> materialized) {
    public ComponentValidationResult {
        issues = List.copyOf(Optional.ofNullable(issues).orElse(List.of()));
        comparison = Optional.ofNullable(comparison).flatMap(value -> value);
        materialized = Optional.ofNullable(materialized).flatMap(value -> value);
    }

    static ComponentValidationResult failed(List<String> issues) {
        return new ComponentValidationResult(false, false, issues, Optional.empty(), Optional.empty());
    }
}
