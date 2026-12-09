package paccor.validator;

import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import paccor.tcg.credential.TraitMap;

/**
 * A reported component and a certificate component that did not match but describe the same part: they share
 * a component class and either manufacturer and model, or serial number.
 *
 * @param expected the component as the platform reports it
 * @param actual the certificate component it was paired with
 * @param differences the trait categories whose values differ
 */
public record ComponentDifference(TraitMap expected, TraitMap actual, List<TraitDifference> differences) {
    /**
     * Copies the differences, so the record cannot change after it is made.
     */
    public ComponentDifference {
        differences = List.copyOf(Optional.ofNullable(differences)
                                            .orElse(List.of()));
    }

    /**
     * The differences as one line.
     * @return the differences joined with "; "
     */
    public String detail() {
        return differences.stream().map(TraitDifference::detail).collect(Collectors.joining("; "));
    }
}
