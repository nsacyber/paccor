package paccor.crypto;

import java.util.Objects;
import lombok.NonNull;
import paccor.json.AlgorithmReferenceDeserializer;
import paccor.json.ObjectMapperFactory;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.annotation.JsonDeserialize;

/**
 * One algorithm, as a caller names it. The same two forms are accepted on the command line and in JSON:
 * <ul>
 *   <li>A name (matched without regard to case): a profile ID ({@code ecdsa-p384-sha384}), a JOSE/COSE
 *       algorithm name ({@code ES384}, {@code PS256}, {@code ML-DSA-65}, {@code RS1}), a Java Security Standard
 *       Algorithm Name ({@code SHA384withECDSA}, {@code SHA-384}; {@code RSASSA-PSS}, {@code ML-DSA} and {@code EdDSA}
 *       name a scheme), an IANA hash function textual name ({@code sha-384}), or an OID.</li>
 *   <li>AlgorithmId JSON form: {@code {"registry": "TPM_ALG_ID", "value": 24}}. The registry may be given by name or number.</li>
 * </ul>
 */
@JsonDeserialize(using = AlgorithmReferenceDeserializer.class)
public sealed interface AlgorithmReference {
    /**
     * An algorithm given by name: a registered name, a profile ID, a JCA name, or a dotted OID.
     * @param name an algorithm name or an OID
     */
    record Named(String name) implements AlgorithmReference {
        /**
         * Trims the name.
         */
        public Named {
            name = Objects.requireNonNull(name, "name").trim();
        }

        @NonNull
        @Override
        public String toString() {
            return name;
        }
    }

    /**
     * AlgorithmId record.
     * @param registry the registry the value comes from
     * @param value the registry's value
     */
    record Registered(AlgorithmRegistry registry, int value) implements AlgorithmReference {
        /**
         * Checks that the registry is given.
         */
        public Registered {
            Objects.requireNonNull(registry, "registry");
        }

        @Override
        public String toString() {
            return "{\"registry\": \"" + registry + "\", \"value\": " + value + "}";
        }
    }

    /**
     * Reads an algorithm reference from its command-line or JSON text form.
     * @param text a name, an OID, or an AlgorithmId JSON object
     * @return the reference
     * @throws IllegalArgumentException if the text is empty or an AlgorithmId object is malformed
     */
    static AlgorithmReference parse(String text) {
        String trimmed = Objects.requireNonNull(text, "text").trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Empty algorithm entry.");
        }
        if (!trimmed.startsWith("{")) {
            return new Named(trimmed);
        }
        try {
            return ObjectMapperFactory.get().readValue(trimmed, AlgorithmReference.class);
        } catch (JacksonException e) {
            throw new IllegalArgumentException("Invalid AlgorithmId " + trimmed + ": " + e.getOriginalMessage(), e);
        }
    }
}
