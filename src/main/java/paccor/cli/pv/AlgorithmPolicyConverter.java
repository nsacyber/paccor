package paccor.cli.pv;

import java.util.Arrays;
import java.util.Locale;
import paccor.crypto.AlgorithmPolicy;
import picocli.CommandLine;

/**
 * Picocli converter for AlgorithmPolicy.
 */
public class AlgorithmPolicyConverter implements CommandLine.ITypeConverter<AlgorithmPolicy> {

    /**
     * Creates the converter.
     */
    public AlgorithmPolicyConverter() {
    }

    @Override
    public AlgorithmPolicy convert(String value) {
        return Arrays.stream(AlgorithmPolicy.values())
                .filter(policy -> policy.name().equals(value.toUpperCase(Locale.ROOT)))
                .findFirst()
                .orElseThrow(() -> new CommandLine.TypeConversionException("'" + value + "' is not one of "
                        + Arrays.toString(AlgorithmPolicy.values())));
    }
}
