package paccor.validator;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.logging.Logger;

/**
 * Collects validation problems for the caller while still writing them to the log.
 */
final class IssueLog {
    private final Logger logger;
    private final List<String> issues = new ArrayList<>();

    IssueLog(Logger logger) {
        this.logger = logger;
    }

    /**
     * Record the problem and log it as a warning.
     */
    void warn(String message) {
        logger.warning(message);
        issues.add(message);
    }

    /**
     * Record problems that were already logged elsewhere.
     */
    void addAll(Collection<String> messages) {
        issues.addAll(messages);
    }

    List<String> issues() {
        return List.copyOf(issues);
    }

    boolean isEmpty() {
        return issues.isEmpty();
    }
}
