package paccor.tcg.credential;

import com.fasterxml.jackson.annotation.JsonCreator;
import lombok.AllArgsConstructor;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import tools.jackson.databind.JsonNode;

/**
 * <pre>{@code
 * RTMTypes ::= BIT STRING {
 *      static (0),
 *      dynamic (1),
 *      nonHost (2),
 *      virtual (3),
 *      hardwareStatic (4),
 *      bMC (5)
 * }
 * }</pre>
 */
@EqualsAndHashCode(callSuper = true)
public class RTMTypes extends ASN1BitStringEnumBase<RTMTypes.Enumerated> {
	/**
	 * Factory object used to provide conversion context.
	 */
	public static final Factory<Enumerated, RTMTypes> FACTORY = factory(Enumerated.class, RTMTypes::new);
    /**
     * RTMTypes options
     */
    @AllArgsConstructor
    @Getter
    public enum Enumerated implements EnumWithIntegerValue {
        /**
         * <pre>{@code
         * static: the platform implements the RTM as part of the early platform firmware; also called a Static Root of Trust for Measurement (SRTM).
         * }</pre>
         */
        Static(0),
        /**
         * <pre>{@code
         * dynamic: the platform implements the RTM after the platform firmware executed; also called a Dynamic Root of Trust for Measurement (DRTM).
         * }</pre>
         */
        dynamic(1),
        /**
         * <pre>{@code
         * nonHost: the platform implements the RTM outside of the CPU or SoC, such as in an independent platform controller.
         * }</pre>
         */
        nonHost(2),
        /**
         * <pre>{@code
         * virtual: the platform implements a virtualized RTM, for example in a Virtual Machine.
         * }</pre>
         */
        virtual(3),
        /**
         * <pre>{@code
         * hardwareStatic: the platform implements a hardware-based RTM.
         * }</pre>
         */
        hardwareStatic(4),
        /**
         * <pre>{@code
         * bMC: the platform implements the RTM in the Baseboard Management Controller.
         * }</pre>
         */
        bMC(5);

        private final int value;
    }

    /**
     * Convert data into a RTMTypes object.
     * @param obj Could be any type that can be transformed into ASN1BitString
     * @return RTMTypes
     */
    public static RTMTypes getInstance(Object obj) {
		return ASN1EnumBase.getInstance(obj, FACTORY);
    }

    /**
     * Read from JSON: a name, a number, or an object, as {@link ASN1EnumBase#fromJsonNode} accepts.
     * @param node JSON value
     * @return {@code RTMTypes}
     */
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    public static RTMTypes fromJson(JsonNode node) {
        return getInstance(node);
    }

    /**
     * New RTMTypes, looking up the given value in the enum class.
     * @param value value to look up
     */
    public RTMTypes(int value) {
        super(value, Enumerated.class);
    }
}
