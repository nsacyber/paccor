package paccor.tcg.credential;

import com.fasterxml.jackson.annotation.JsonCreator;
import lombok.AllArgsConstructor;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import tools.jackson.databind.JsonNode;

/**
 * <pre>{@code
 * AttributeStatus ::= ENUMERATED {
 *      added (0),
 *      modified (1),
 *      removed (2) }
 * }</pre>
 */
@EqualsAndHashCode(callSuper = true)
public class AttributeStatus extends ASN1EnumeratedEnumBase<AttributeStatus.Enumerated> {
    /**
     * Factory object used to provide conversion context.
     */
    public static final Factory<Enumerated, AttributeStatus> FACTORY = factory(Enumerated.class, AttributeStatus::new, "status", "traitValue");

    /**
     * AttributeStatus options
     */
    @AllArgsConstructor
    @Getter
    public enum Enumerated implements EnumWithIntegerValue {
        /**
         * Information added
         */
        added(0),
        /**
         * Information modified
         */
        modified(1),
        /**
         * Information removed
         */
        removed(2);

        private final int value;
    }

    /**
     * Convert data into an AttributeStatus object.
     * @param obj Could be any type that can be transformed into ASN1Enumerated
     * @return AttributeStatus
     */
	public static AttributeStatus getInstance(Object obj) {
		return ASN1EnumBase.getInstance(obj, FACTORY);
	}

	/**
	 * Read from JSON: a name, a number, or an object, as {@link ASN1EnumBase#fromJsonNode} accepts.
	 * @param node JSON value
	 * @return {@code AttributeStatus}
	 */
	@JsonCreator(mode = JsonCreator.Mode.DELEGATING)
	public static AttributeStatus fromJson(JsonNode node) {
		return getInstance(node);
	}

    /**
     * New AttributeStatus, looking up the given value in the enum class.
     * @param value value to look up
     */
	public AttributeStatus(int value) {
		super(value, Enumerated.class);
	}
}
