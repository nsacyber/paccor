package paccor.normalization;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TraitMap;

/**
 * A component after normalization, split into traits. Ignores trait order.
 * @param source the original component
 * @param hardware translated hardware traits and how often each occurs
 * @param references translated CertificateIdentifierTraits and how often each occurs
 */
public record CanonicalComponent(
        TraitMap source,
        Map<CanonicalTrait, Long> hardware,
        Map<CanonicalTrait, Long> references) {

    private static final Set<ASN1ObjectIdentifier> IDENTITY_CATEGORIES = Set.of(
            TCGObjectIdentifier.tcgTrCatComponentClass,
            TCGObjectIdentifier.tcgTrCatComponentManufacturer,
            TCGObjectIdentifier.tcgTrCatComponentModel,
            TCGObjectIdentifier.tcgTrCatComponentSerial
    );

    /**
     * Copies the trait maps, so the component cannot change after it is made.
     */
    public CanonicalComponent {
        hardware = Map.copyOf(hardware);
        references = Map.copyOf(references);
    }

    /**
     * Count traits so that comparison works regardless of order.
     * @param traits translated traits
     * @return each distinct trait with its number of occurrences
     */
    public static Map<CanonicalTrait, Long> count(List<CanonicalTrait> traits) {
        return traits.stream().collect(Collectors.groupingBy(Function.identity(), Collectors.counting()));
    }

    /**
     * Whether one set of trait counts includes another.
     * @param superset trait counts that should include the other
     * @param subset trait counts that should be included
     * @return true if every trait in {@code subset} occurs at least as often in {@code superset}
     */
    public static boolean includes(Map<CanonicalTrait, Long> superset, Map<CanonicalTrait, Long> subset) {
        return subset.entrySet().stream()
                .allMatch(entry -> superset.getOrDefault(entry.getKey(), 0L) >= entry.getValue());
    }

    /**
     * Whether the component can be identified.
     * @return true if the component has the class, manufacturer, and model needed to identify it
     */
    public boolean hasIdentity() {
        return hardware.keySet().stream()
                .map(CanonicalTrait::traitCategory)
                .collect(Collectors.toSet())
                .containsAll(ComponentCanonicalizer.REQUIRED_IDENTITY_CATEGORIES);
    }

    /**
     * The traits that identify the component.
     * @return the class, manufacturer, model, and serial traits that identify the component
     */
    public Map<CanonicalTrait, Long> identity() {
        return hardware.entrySet().stream()
                .filter(entry -> IDENTITY_CATEGORIES.contains(entry.getKey().traitCategory()))
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
    }

    /**
     * Whether two components describe the same hardware: equal hardware traits, references aside.
     * @param other another component
     * @return true if both components describe the same hardware
     */
    public boolean sameHardware(CanonicalComponent other) {
        return hardware.equals(other.hardware());
    }

    /**
     * Whether two components are the same component, by their identifying traits.
     * @param other another component
     * @return true if both components can be identified and their identities are equal
     */
    public boolean sameIdentity(CanonicalComponent other) {
        return hasIdentity() && other.hasIdentity() && identity().equals(other.identity());
    }
}
