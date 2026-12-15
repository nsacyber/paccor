package paccor.validator;

import java.util.List;
import java.util.Optional;

/**
 * Result of comparing reported components with certificate components.
 *
 * @param ok true if every component paired and the counts agree, or, when uncertified components are allowed, every
 *           certificate component paired
 * @param issues readable problems, one per line of {@link #detail()}
 * @param match the components left unpaired on either side
 * @param differences unpaired components that describe the same part, with the trait categories that differ
 */
public record ComponentValidationReport(boolean ok, List<String> issues, ComponentMatcher.MatchResult match, List<ComponentDifference> differences) {
    /**
     * Copies the lists and fills in an empty match for null, so the report cannot change after it is made.
     */
    public ComponentValidationReport {
        issues = List.copyOf(
                        Optional.ofNullable(issues)
                                .orElse(List.of()));
        match = Optional.ofNullable(match)
                .orElseGet(() -> new ComponentMatcher.MatchResult(List.of(), List.of()));
        differences = List.copyOf(
                        Optional.ofNullable(differences)
                                .orElse(List.of()));
    }

    /**
     * Constructor with null match and differences parameters.
     * @param ok whether the components match
     * @param issues the problems found
     */
    public ComponentValidationReport(boolean ok, List<String> issues) {
        this(ok, issues, null, null);
    }

    /**
     * Print issues.
     * @return String
     */
    public String detail() {
        if (issues.isEmpty()) {
            return "";
        }
        return String.join(System.lineSeparator(), issues);
    }
}
