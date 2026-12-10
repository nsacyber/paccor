package paccor.tcg.credential;

import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import jakarta.validation.constraints.NotNull;
import java.util.List;
import lombok.Builder;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NonNull;
import lombok.ToString;
import lombok.extern.jackson.Jacksonized;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.DERSequence;

/**
 * <pre>{@code
 * FIPSLevel ::= SEQUENCE {
 *      version IA5STRING (SIZE (1..STRMAX)), -- 140-1 or 140-2
 *      level SecurityLevel,
 *      plus BOOLEAN DEFAULT FALSE }
 * }</pre>
 */
@Builder(toBuilder = true)
@EqualsAndHashCode(callSuper = false)
@Getter
@Jacksonized
@JsonFormat(with = JsonFormat.Feature.ACCEPT_CASE_INSENSITIVE_PROPERTIES)
@JsonIgnoreProperties(ignoreUnknown = true)
@ToString
public class FIPSLevel extends ASN1Object {
	private static final int MIN_SEQUENCE_SIZE = 2;
	private static final int MAX_SEQUENCE_SIZE = 3;

	@NonNull
	@NotNull
	private final ASN1IA5String version;
	@NonNull
	@NotNull
	private final SecurityLevel level;
	@Builder.Default
	@NonNull
	private final ASN1Boolean plus = ASN1Boolean.FALSE; // default false

	/**
	 * Creates a new FIPSLevel.
	 * @param version the version
	 * @param level the level
	 * @param plus the plus; default false
	 */
	public FIPSLevel(@NonNull ASN1IA5String version, @NonNull SecurityLevel level, @NonNull ASN1Boolean plus) {
		this.version = version;
		this.level = level;
		this.plus = plus;
	}

	/**
	 * Creates a new FIPSLevel with only its defaults set. Use {@code builder()} to make one with values.
	 */
	public FIPSLevel() {
		this.version = null;
		this.level = null;
		this.plus = ASN1Boolean.FALSE;
	}

	/**
	 * Attempts to cast the provided object.
	 * If the object is an ASN1Sequence, the object is parsed by fromASN1Sequence.
	 * @param obj the object to parse
	 * @return FIPSLevel
	 */
	public static final FIPSLevel getInstance(Object obj) {
		if (obj == null || obj instanceof FIPSLevel) {
			return (FIPSLevel) obj;
		}
		if (obj instanceof ASN1Sequence || obj instanceof ASN1TaggedObject) {
			return FIPSLevel.fromASN1Sequence(ASN1Utils.getSequence(obj));
		}
		throw new IllegalArgumentException("Illegal argument in getInstance: " + obj.getClass().getName());
	}

	/**
	 * Attempts to parse the given ASN1Sequence.
	 * @param seq An ASN1Sequence
	 * @return FIPSLevel
	 */
	public static final FIPSLevel fromASN1Sequence(@NonNull ASN1Sequence seq) {
		Definitions.warnOnExtraElements(seq, FIPSLevel.MAX_SEQUENCE_SIZE, FIPSLevel.class);
		if (seq.size() < FIPSLevel.MIN_SEQUENCE_SIZE) {
			throw new IllegalArgumentException("Bad sequence size: " + seq.size());
		}

		List<ASN1Object> untaggedElements = ASN1Utils.requireUntagged(seq, MIN_SEQUENCE_SIZE);

		FIPSLevel.FIPSLevelBuilder builder = FIPSLevel.builder()
				.version(ASN1IA5String.getInstance(untaggedElements.get(0)))
				.level(SecurityLevel.getInstance(untaggedElements.get(1)));

		builder.plus(untaggedElements.stream()
				.skip(2)
				.findFirst()
				.map(ASN1Utils::getBoolean)
				.orElse(ASN1Boolean.FALSE));

		return builder.build();
	}

	/**
	 * @return This object as an ASN1Sequence
	 */
	public ASN1Primitive toASN1Primitive() {
		ASN1EncodableVector vec = new ASN1EncodableVector();
		vec.add(version);
		vec.add(level);
		if (plus.isTrue()) {
			vec.add(plus);
		}
		return new DERSequence(vec);
	}
}
