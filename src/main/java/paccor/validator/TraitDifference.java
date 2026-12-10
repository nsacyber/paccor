package paccor.validator;

import java.util.List;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.tcg.credential.OidNames;

/**
 * One trait category whose values differ between a reported component and the certificate component it was
 * paired with. Values are shown as encoded; the comparison that found the difference used canonical values.
 *
 * @param category trait category OID
 * @param expected values the platform reported, in order
 * @param actual values the certificate records, in order
 */
public record TraitDifference(ASN1ObjectIdentifier category, List<String> expected, List<String> actual) {
    /**
     * Copies the value lists, so the difference cannot change after it is made.
     */
    public TraitDifference {
        expected = List.copyOf(Optional.ofNullable(expected).orElse(List.of()));
        actual = List.copyOf(Optional.ofNullable(actual).orElse(List.of()));
    }

    /**
     * The category's name.
     * @return the category name, such as {@code tcgTrCatComponentSerial}, or its OID when the name is unknown
     */
    public String categoryName() {
        return OidNames.name(category).orElseGet(() -> Optional.ofNullable(category).map(ASN1ObjectIdentifier::getId).orElse("?"));
    }

    /**
     * The difference as one line.
     * @return "category: expected [..], certificate [..]"
     */
    public String detail() {
        return categoryName() + ": expected " + expected + ", certificate " + actual;
    }
}
