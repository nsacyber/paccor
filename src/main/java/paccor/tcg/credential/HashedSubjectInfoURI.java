package paccor.tcg.credential;

import jakarta.validation.constraints.NotNull;
import java.util.List;
import java.util.Optional;
import lombok.Builder;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NonNull;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.DERSequence;

/**
 * <pre>{@code
 * HashedSubjectInfoURI ::= SEQUENCE {
 *      documentURI IA5String (SIZE (1..URIMAX)),
 *      documentAccessInfo OBJECT IDENTIFIER OPTIONAL,
 *      documentHashInfo HashAlgAndValue OPTIONAL }
 * }</pre>
 */
@Builder(toBuilder = true)
@EqualsAndHashCode(callSuper = false)
@Getter
public class HashedSubjectInfoURI extends ASN1Object {
	private static final int MIN_SEQUENCE_SIZE = 1;
	private static final int MAX_SEQUENCE_SIZE = 3;

	@NonNull
	@NotNull
	private final ASN1IA5String documentURI;
	private final ASN1ObjectIdentifier documentAccessInfo; // optional
	private final HashAlgAndValue documentHashInfo; // optional

	/**
	 * Creates a new HashedSubjectInfoURI.
	 * @param documentURI the document URI
	 * @param documentAccessInfo the document access info; optional
	 * @param documentHashInfo the document hash info; optional
	 */
	public HashedSubjectInfoURI(
			@NonNull ASN1IA5String documentURI,
			ASN1ObjectIdentifier documentAccessInfo,
			HashAlgAndValue documentHashInfo) {
		this.documentURI = documentURI;
		this.documentAccessInfo = documentAccessInfo;
		this.documentHashInfo = documentHashInfo;
	}

	/**
	 * Creates a new HashedSubjectInfoURI with no fields set. Use {@code builder()} to make one with values.
	 */
	public HashedSubjectInfoURI() {
		this.documentURI = null;
		this.documentAccessInfo = null;
		this.documentHashInfo = null;
	}

	/**
	 * Attempts to cast the provided object.
	 * If the object is an ASN1Sequence, the object is parsed by fromASN1Sequence.
	 * @param obj the object to parse
	 * @return HashedSubjectInfoURI
	 */
	public static final HashedSubjectInfoURI getInstance(Object obj) {
		if (obj == null || obj instanceof HashedSubjectInfoURI) {
			return (HashedSubjectInfoURI) obj;
		}
		if (obj instanceof ASN1Sequence || obj instanceof ASN1TaggedObject) {
			return HashedSubjectInfoURI.fromASN1Sequence(ASN1Utils.getSequence(obj));
		}
		throw new IllegalArgumentException("Illegal argument in getInstance: " + obj.getClass().getName());
	}

	/**
	 * Attempts to parse the given ASN1Sequence.
	 * @param seq An ASN1Sequence
	 * @return HashedSubjectInfoURI
	 */
	public static final HashedSubjectInfoURI fromASN1Sequence(@NonNull ASN1Sequence seq) {
		Definitions.warnOnExtraElements(seq, HashedSubjectInfoURI.MAX_SEQUENCE_SIZE, HashedSubjectInfoURI.class);
		if (seq.size() < HashedSubjectInfoURI.MIN_SEQUENCE_SIZE) {
			throw new IllegalArgumentException("Bad sequence size: " + seq.size());
		}

        List<ASN1Object> untaggedElements = ASN1Utils.requireUntagged(seq, MIN_SEQUENCE_SIZE);

		HashedSubjectInfoURI.HashedSubjectInfoURIBuilder builder = HashedSubjectInfoURI.builder()
				.documentURI(ASN1IA5String.getInstance(untaggedElements.getFirst()));

		// documentAccessInfo can only be at position 1 if it exists
		Optional.ofNullable(ASN1Utils.safeGetDefaultElementFromSequence(seq, 1, null, ASN1Utils::getOID))
				.ifPresent(builder::documentAccessInfo);

		// HashInfo could be at position 1 or 2 if present
		Optional.ofNullable(ASN1Utils.safeGetFirstInstanceFromSequenceGivenRange(seq, 1, 2, null, HashAlgAndValue::getInstance))
				.ifPresent(builder::documentHashInfo);

		return builder.build();
	}

	/**
	 * @return This object as an ASN1Sequence
	 */
	public ASN1Primitive toASN1Primitive() {
		ASN1EncodableVector vec = new ASN1EncodableVector();
		vec.add(documentURI);
		if (documentAccessInfo != null) {
			vec.add(documentAccessInfo);
		}
		if (documentHashInfo != null) {
			vec.add(documentHashInfo);
		}
		return new DERSequence(vec);
	}
}
