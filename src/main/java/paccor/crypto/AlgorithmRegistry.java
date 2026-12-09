package paccor.crypto;

import java.util.Arrays;
import java.util.Optional;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import paccor.normalization.HexNormalizer;

/**
 * Registries an {@link AlgorithmReference.Registered} value can come from.
 */
@Getter
@RequiredArgsConstructor
public enum AlgorithmRegistry {
    /**
     * TCG Algorithm Registry {@code TPM_ALG_ID} values. Signature schemes and hashes are separate values.
     */
    TPM_ALG_ID(1),
    /**
     * IANA COSE Algorithms registry values.
     */
    COSE(2),
    /**
     * TCG DICE algorithm values. paccor has no resolution table for this registry yet.
     */
    TCG_DICE(3);

    private final int number;

    /**
     * Finds a registry by name or number.
     * @param text registry name (case ignored) or its number
     * @return the registry, if the text names one
     */
    public static Optional<AlgorithmRegistry> parse(String text) {
        String trimmed = Optional.ofNullable(text).map(String::trim).orElse("");
        Optional<Integer> number = HexNormalizer.parseIntOrPrefixedHex(trimmed);
        return Arrays.stream(values())
                .filter(registry -> registry.name().equalsIgnoreCase(trimmed) || number.equals(Optional.of(registry.number)))
                .findFirst();
    }
}
