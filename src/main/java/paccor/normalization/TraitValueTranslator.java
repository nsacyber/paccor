package paccor.normalization;

import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * SPI for translating/normalizing a trait's value to a canonical representation
 * based on its identifiers. Implementations must be pure (no side-effects)
 * and return a value suitable for equality comparison.
 */
public interface TraitValueTranslator {
    /**
     * Whether this translator applies for the given identifiers.
     * @param traitId the trait's type (traitId)
     * @param traitCategory the trait's category (traitCategory)
     * @param traitRegistry the registry the trait's value is defined by (traitRegistry)
     * @return true if {@link #translate} should be applied to the trait's value
     */
    boolean supports(ASN1ObjectIdentifier traitId,
                     ASN1ObjectIdentifier traitCategory,
                     ASN1ObjectIdentifier traitRegistry);

    /**
     * Return a normalized/canonical value. If no change, return the same instance.
     * @param traitId the trait's type (traitId)
     * @param traitCategory the trait's category (traitCategory)
     * @param traitRegistry the registry the trait's value is defined by (traitRegistry)
     * @param rawValue the trait's value (traitValue)
     * @return the normalized value, or {@code rawValue} itself when nothing changes
     */
    ASN1Object translate(ASN1ObjectIdentifier traitId,
                         ASN1ObjectIdentifier traitCategory,
                         ASN1ObjectIdentifier traitRegistry,
                         ASN1Object rawValue);
}
