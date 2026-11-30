package paccor.tcg.credential;

import com.fasterxml.jackson.annotation.JsonCreator;
import lombok.AllArgsConstructor;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import tools.jackson.databind.JsonNode;

/**
 * <pre>{@code
 * PlatformFirmwareUpdateCompliance ::= BIT STRING {
 *      sp800-147 (0),
 *      sp800-147B (1),
 *      sp800-193 (2)
 * }
 * }</pre>
 */
@EqualsAndHashCode(callSuper = true)
public class PlatformFirmwareUpdateCompliance extends ASN1BitStringEnumBase<PlatformFirmwareUpdateCompliance.Enumerated> {
	/**
	 * Factory object used to provide conversion context.
	 */
	public static final Factory<Enumerated, PlatformFirmwareUpdateCompliance> FACTORY = factory(Enumerated.class, PlatformFirmwareUpdateCompliance::new);
    /**
     * PlatformFirmwareUpdateCompliance options
     */
    @AllArgsConstructor
    @Getter
    public enum Enumerated implements EnumWithIntegerValue {
        /**
         * <pre>{@code
         * sp800-147: Platform firmware update complies with SP800-147.
         * }</pre>
         */
        sp800_147(0),

        /**
         * <pre>{@code
         * sp800-147B: Platform firmware update complies with SP800-147B; this option only applies to Server platforms.
         * }</pre>
         */
        sp800_147B(1),

        /**
         * <pre>{@code
         * sp800-193: Platform firmware update complies with SP800-193.
         * }</pre>
         */
        sp800_193(2);

        private final int value;
    }

    /**
     * Convert data into a PlatformFirmwareUpdateCompliance object.
     * @param obj Could be any type that can be transformed into ASN1BitString.
     * @return PlatformFirmwareUpdateCompliance
     */
    public static PlatformFirmwareUpdateCompliance getInstance(Object obj) {
		return ASN1EnumBase.getInstance(obj, FACTORY);
    }

    /**
     * Read from JSON: a name, a number, or an object, as {@link ASN1EnumBase#fromJsonNode} accepts.
     * @param node JSON value
     * @return {@code PlatformFirmwareUpdateCompliance}
     */
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    public static PlatformFirmwareUpdateCompliance fromJson(JsonNode node) {
        return getInstance(node);
    }

    /**
     * New PlatformFirmwareUpdateCompliance, looking up the given value in the enum class.
     * @param value value to look up
     */
    public PlatformFirmwareUpdateCompliance(int value) {
        super(value, Enumerated.class);
    }
}
