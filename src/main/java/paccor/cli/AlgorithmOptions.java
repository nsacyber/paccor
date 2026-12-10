package paccor.cli;

import java.util.List;
import paccor.cli.pv.AlgorithmPolicyConverter;
import paccor.crypto.AlgorithmPolicy;
import paccor.crypto.AlgorithmPreferences;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/**
 * Shared algorithm options for CLI commands. Each command picks the default policy.
 */
@Command
public class AlgorithmOptions {

    /**
     * Creates the options; picocli sets them from the command line.
     */
    public AlgorithmOptions() {
    }

    /**
     * Splits a comma-separated list at commas outside AlgorithmId JSON objects.
     */
    public static final String SPLIT_OUTSIDE_JSON = ",(?![^{}]*})";

    /**
     * Help text describing the forms an algorithm can be given in.
     */
    public static final String ALGORITHM_FORMS = "Give a name (ES384, PS256, ML-DSA-65, SHA384withECDSA, a profile ID such as "
            + "ecdsa-p384-sha384, a scheme such as RSASSA-PSS or ML-DSA), an OID, or an AlgorithmId such as "
            + "'{\"registry\": \"TPM_ALG_ID\", \"value\": 24}'.";

    @Option(names = CliOptionNames.ACCEPT_SIG_ALG_LONG, split = SPLIT_OUTSIDE_JSON, paramLabel = "ALG", description = {
            "Accepted signature algorithms, highest priority first. Comma separated or repeated. " + ALGORITHM_FORMS,
            "A scheme without a hash (TPM_ALG_ECDSA, RSASSA-PSS) is combined with each accepted hash.",
            "Default: the paccor default list."})
    List<String> signatureAlgorithms;

    @Option(names = CliOptionNames.ACCEPT_HASH_ALG_LONG, split = SPLIT_OUTSIDE_JSON, paramLabel = "HASH", description = {
            "Accepted hash algorithms, highest priority first. Comma separated or repeated. A name (SHA-384, sha-384), "
                    + "an OID, or an AlgorithmId. A signature algorithm is accepted only if its hash is too.",
            "Default: SHA-384, SHA-512, SHA3-384, SHA3-512, SHA-256, SHA3-256."})
    List<String> hashAlgorithms;

    @Option(names = CliOptionNames.ALGORITHM_POLICY_LONG, paramLabel = "POLICY", converter = AlgorithmPolicyConverter.class, description = {
            "How the accepted lists are applied: ${COMPLETION-CANDIDATES}.",
            "ENFORCED rejects an algorithm outside the lists, INFORMATIONAL reports it, IGNORED does not consult them."})
    AlgorithmPolicy policy;

    /**
     * The accepted algorithm lists the options give.
     * @param defaultPolicy the command's policy when none was given
     * @return the resolved preferences
     * @throws IllegalArgumentException if an entry is malformed or a given list resolves to nothing
     */
    public AlgorithmPreferences preferences(AlgorithmPolicy defaultPolicy) {
        return AlgorithmPreferences.parse(signatureAlgorithms, hashAlgorithms, AlgorithmPolicy.orDefault(policy, defaultPolicy));
    }
}
