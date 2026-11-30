package paccor.tcg.credential;

import com.fasterxml.jackson.annotation.JsonCreator;
import lombok.AllArgsConstructor;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import tools.jackson.databind.JsonNode;

/**
 * <pre>{@code
 * -- V1.1 of this specification adds hybrid and physical.
 * -- Hybrid means the measurement root is capable of static AND dynamic
 * -- Physical means that the root is anchored by a physical TPM
 * -- Virtual means the TPM is virtualized (possibly running in a VMM).
 * -- TPMs or RTMs might leverage other lower layer RTMs to virtualize the
 * -- the capabilities of the platform.
 *
 * MeasurementRootType ::= ENUMERATED {
 *      static (0),
 *      dynamic (1),
 *      nonHost (2),
 *      hybrid (3),
 *      physical (4),
 *      virtual (5) }
 * }</pre>
 */
@EqualsAndHashCode(callSuper = true)
public class MeasurementRootType extends ASN1EnumeratedEnumBase<MeasurementRootType.Enumerated> {
	/**
	 * Factory object used to provide conversion context.
	 */
	public static final Factory<Enumerated, MeasurementRootType> FACTORY = factory(Enumerated.class, MeasurementRootType::new);

	/**
	 * MeasurementRootType options
	 */
	@AllArgsConstructor
	@Getter
	public enum Enumerated implements EnumWithIntegerValue {
		/**
		 * static: static RTM
		 */
		Static(0),
		/**
		 * dynamic: dynamic RTM
		 */
		dynamic(1),
		/**
		 * nonHost: nonHost RTM
		 */
		nonHost(2),
		/**
		 * hybrid: capable of static AND dynamic
		 */
		hybrid(3),
		/**
		 * physical: root is anchored by a physical TPM
		 */
		physical(4),
		/**
		 * virtual: TPM is virtualized (possibly running in a VMM)
		 */
		virtual(5);

		private final int value;
	}

	/**
	 * Convert data into a MeasurementRootType object.
	 * @param obj Could be any type that can be transformed into ASN1Enumerated
	 * @return MeasurementRootType
	 */
	public static MeasurementRootType getInstance(Object obj) {
		return ASN1EnumBase.getInstance(obj, FACTORY);
	}

	/**
	 * Read from JSON: a name, a number, or an object, as {@link ASN1EnumBase#fromJsonNode} accepts.
	 * @param node JSON value
	 * @return {@code MeasurementRootType}
	 */
	@JsonCreator(mode = JsonCreator.Mode.DELEGATING)
	public static MeasurementRootType fromJson(JsonNode node) {
		return getInstance(node);
	}

	/**
	 * New MeasurementRootType, looking up the given value in the enum class.
	 * @param value value to look up
	 */
	public MeasurementRootType(int value) {
		super(value, Enumerated.class);
	}
}
