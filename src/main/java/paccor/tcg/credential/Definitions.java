package paccor.tcg.credential;

import java.util.Optional;
import java.util.function.Predicate;
import lombok.NonNull;
import lombok.extern.java.Log;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1String;

/**
 * Static definitions from the Platform Certificate specification(s).
 */
@Log
public class Definitions {

    /**
     * Not instantiated: the class has only static members.
     */
    private Definitions() {
    }

	/**
	 * URIMAX is a constant used to provide an upper bound on the length of a URI included in the platform certificate.
	 */
	public static final int URIMAX = 1024;
	/**
	 * STRMAX is a constant defining the upper bound on the length of a string type
	 */
	public static final int STRMAX = 256;
	/**
	 * CONFIGMAX was an upper bound on the platform configuration lists in v1.0.
	 */
	public static final int CONFIGMAX = 32;
	/**
	 * REFMAX was a constant used to provide an upper bound on URI lists.
	 */
	public static final int REFMAX = 32;
	/**
	 * CERTSTRMAX is a constant defining the upper bound on the length of a string containing a PEM-encoded certificate.
	 */
	public static final int CERTSTRMAX = 102400;
	/**
	 * MAX indicates that the upper bound is unspecified.
	 * Placing Integer.MAX_VALUE here since collections and lists will return that if the size is >= that.
	 * Size constraints already set Integer.MAX_VALUE as the upper bound unless specified.
	 */
	public static final int MAX = Integer.MAX_VALUE;
	/**
	 * MAX indicates that the upper bound is unspecified.
	 * But reading unlimited elements can exhaust resources.
	 * Setting a large limit.
	 */
	public static final int MAX_COLLECTION_ELEMENTS = 4096;

	/**
	 * Returns a predicate that checks if the given ASN1String meets URIMAX length limits.
	 * @return Predicate&lt;ASN1String&gt;
	 */
	public static final Predicate<ASN1String> checkURIMAX() {
		return (o -> testStringLength(o, URIMAX));
	}

	/**
	 * Returns a predicate that checks if the given ASN1String meets STRMAX length limits.
	 * @return Predicate&lt;ASN1String&gt;
	 */
	public static final Predicate<ASN1String> checkSTRMAX() {
		return (o -> testStringLength(o, STRMAX));
	}

	/**
	 * Returns a predicate that checks if the given ASN1String meets CONFIGMAX length limits.
	 * @return Predicate&lt;ASN1String&gt;
	 */
	public static final Predicate<ASN1String> checkCONFIGMAX() {
		return (o -> testStringLength(o, CONFIGMAX));
	}

	/**
	 * Returns a predicate that checks if the given ASN1String meets REFMAX length limits.
	 * @return Predicate&lt;ASN1String&gt;
	 */
	public static final Predicate<ASN1String> checkREFMAX() {
		return (o -> testStringLength(o, REFMAX));
	}

	/**
	 * Returns a predicate that checks if the given ASN1String meets CERTSTRMAX length limits.
	 * @return Predicate&lt;ASN1String&gt;
	 */
	public static final Predicate<ASN1String> checkCERTSTRMAX() {
		return (o -> testStringLength(o, CERTSTRMAX));
	}

	/**
	 * Returns a predicate that checks if the given ASN1Sequence meets the application
	 * collection-size limit for a profile field bounded by MAX.
	 * @return Predicate&lt;ASN1Sequence&gt;
	 */
	public static final Predicate<ASN1Sequence> checkMAX_COLLECTION_ELEMENTS() {
		return seq -> seq != null && seq.size() <= MAX_COLLECTION_ELEMENTS;
	}

	/**
	 * Checks a string against a specification bound {@code SIZE (1..max)}. paccor reports this in
	 * {@code view --diagnose} only; it never rejects a value, because values must match what the device reports.
	 *
	 * @param str the {@code ASN1String} to check; must not be null
	 * @param max the upper bound from the specification
	 * @return {@code true} if the string has at least 1 and at most {@code max} characters
	 */
	public static final boolean testStringLength(@NonNull ASN1String str, int max) {
		return (str.getString().length() >= 1 && str.getString().length() <= max);
	}

	/**
	 * Checks that a sequence has no more elements than paccor reads ({@link #MAX_COLLECTION_ELEMENTS}).
	 * @param seq the sequence
	 * @throws IllegalArgumentException if it has more
	 */
	public static void checkCollectionSize(@NonNull ASN1Sequence seq) {
		if (!Definitions.checkMAX_COLLECTION_ELEMENTS().test(seq)) {
			throw new IllegalArgumentException("Too many collection elements: " + seq.size()
					+ " (maximum " + MAX_COLLECTION_ELEMENTS + ")");
		}
	}

	/**
	 * Logs a warning when a structure has more elements than the specification defines.
	 * The extra elements are ignored rather than rejected, so certificates from a newer minor
	 * version still decode, but the warning shows that some content was not processed.
	 * @param seq the sequence being decoded
	 * @param knownElements the most elements the supported specification defines for this structure
	 * @param type the structure being decoded
	 */
	public static void warnOnExtraElements(@NonNull ASN1Sequence seq, int knownElements, @NonNull Class<?> type) {
		Optional.of(seq.size())
				.filter(size -> size > knownElements)
				.ifPresent(size -> log.warning(type.getSimpleName() + " has " + size
						+ " elements but only " + knownElements + " are defined. The extra elements were ignored."));
	}
}
