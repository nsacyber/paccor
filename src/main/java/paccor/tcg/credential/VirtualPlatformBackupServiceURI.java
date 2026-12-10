package paccor.tcg.credential;

import jakarta.validation.constraints.NotNull;
import java.util.Optional;
import lombok.Builder;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NonNull;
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
 * VirtualPlatformBackupServiceURI ::= SEQUENCE {
 *      restoreAllowed BOOLEAN DEFAULT FALSE,
 *      backupServiceURI IA5String }
 * }</pre>
 */
@Builder(toBuilder = true)
@EqualsAndHashCode(callSuper = false)
@Getter
public class VirtualPlatformBackupServiceURI extends ASN1Object {
	private static final int MIN_SEQUENCE_SIZE = 1;
	private static final int MAX_SEQUENCE_SIZE = 2;

    @Builder.Default
	@NonNull
	@NotNull
	private final ASN1Boolean restoreAllowed = ASN1Boolean.FALSE; // default false
	@NonNull
	@NotNull
	private final ASN1IA5String backupServiceURI;

	/**
	 * Creates a new VirtualPlatformBackupServiceURI.
	 * @param restoreAllowed the restore allowed; default false
	 * @param backupServiceURI the backup service URI
	 */
	public VirtualPlatformBackupServiceURI(
			@NonNull ASN1Boolean restoreAllowed,
			@NonNull ASN1IA5String backupServiceURI) {
		this.restoreAllowed = restoreAllowed;
		this.backupServiceURI = backupServiceURI;
	}

	/**
	 * Creates a new VirtualPlatformBackupServiceURI with only its defaults set. Use {@code builder()} to make one with values.
	 */
	public VirtualPlatformBackupServiceURI() {
		this.backupServiceURI = null;
		this.restoreAllowed = ASN1Boolean.FALSE;
	}

	/**
	 * Attempts to cast the provided object.
	 * If the object is an ASN1Sequence, the object is parsed by fromASN1Sequence.
	 * @param obj the object to parse
	 * @return VirtualPlatformBackupServiceURI
	 */
	public static final VirtualPlatformBackupServiceURI getInstance(Object obj) {
		if (obj == null || obj instanceof VirtualPlatformBackupServiceURI) {
			return (VirtualPlatformBackupServiceURI) obj;
		}
        if (obj instanceof ASN1Sequence || obj instanceof ASN1TaggedObject) {
            return fromASN1Sequence(ASN1Utils.getSequence(obj));
		}
		throw new IllegalArgumentException("Illegal argument in getInstance: " + obj.getClass().getName());
	}

	/**
	 * Attempts to parse the given ASN1Sequence.
	 * @param seq An ASN1Sequence
	 * @return VirtualPlatformBackupServiceURI
	 */
	public static final VirtualPlatformBackupServiceURI fromASN1Sequence(@NonNull ASN1Sequence seq) {
		Definitions.warnOnExtraElements(seq, VirtualPlatformBackupServiceURI.MAX_SEQUENCE_SIZE, VirtualPlatformBackupServiceURI.class);
		if (seq.size() < VirtualPlatformBackupServiceURI.MIN_SEQUENCE_SIZE) {
			throw new IllegalArgumentException("Bad sequence size: " + seq.size());
		}

		VirtualPlatformBackupServiceURI.VirtualPlatformBackupServiceURIBuilder builder = VirtualPlatformBackupServiceURI.builder();
		builder.restoreAllowed(ASN1Utils.safeGetDefaultElementFromSequence(seq, 0, ASN1Boolean.FALSE, ASN1Utils::getBoolean));
		// uri is required
		Optional.ofNullable(ASN1Utils.safeGetFirstInstanceFromSequenceGivenRange(seq, 0, 1, null, ASN1Utils::getIA5String))
				.ifPresent(builder::backupServiceURI);

		return builder.build();
	}

	/**
	 * @return This object as an ASN1Sequence
	 */
	public ASN1Primitive toASN1Primitive() {
		ASN1EncodableVector vec = new ASN1EncodableVector();
		if (restoreAllowed.isTrue()) {
			vec.add(restoreAllowed);
		}
		vec.add(backupServiceURI);
		return new DERSequence(vec);
	}
}
