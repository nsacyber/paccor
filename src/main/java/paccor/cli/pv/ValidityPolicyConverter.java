package paccor.cli.pv;

import java.util.Arrays;
import java.util.Locale;
import paccor.validator.ValidityPolicy;
import picocli.CommandLine;

/**
 * Picocli converter for ValidityPolicy, ignoring case.
 */
public class ValidityPolicyConverter implements CommandLine.ITypeConverter<ValidityPolicy> {
    @Override
    public ValidityPolicy convert(String value) {
        return Arrays.stream(ValidityPolicy.values())
                .filter(policy -> policy.name().equals(value.toUpperCase(Locale.ROOT)))
                .findFirst()
                .orElseThrow(() -> new CommandLine.TypeConversionException("'" + value + "' is not one of "
                        + Arrays.toString(ValidityPolicy.values())));
    }
}
