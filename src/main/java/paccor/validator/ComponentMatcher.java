package paccor.validator;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import lombok.Builder;
import lombok.Singular;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.normalization.CanonicalComponent;
import paccor.normalization.CanonicalTrait;
import paccor.normalization.ComponentCanonicalizer;
import paccor.normalization.ComponentIdentifierV2Converter;
import paccor.normalization.PlatformConfigurationNormalizer;
import paccor.normalization.TraitValueTranslator;
import paccor.normalization.pci.PcieVpdTranslator;
import paccor.tcg.credential.ASN1Utils;
import paccor.tcg.credential.ComponentIdentifierV2;
import paccor.tcg.credential.PlatformConfigurationV2;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TraitCollection;
import paccor.tcg.credential.TraitMap;

/**
 * Matches components. Two components pair when their hardware traits are equal after
 * normalization and the {@link ComponentReferenceCheck} accepts their certificate references.
 */
public final class ComponentMatcher {
    /**
     * The PCI component class registry (tcg-registry-componentClass-pcie).
     */
    public static final ASN1ObjectIdentifier PCI_REGISTRY_OID = TCGObjectIdentifier.tcgRegistryComponentClassPcie.intern();

    /**
     * Compares trait values exactly as the certificate and the platform give them.
     */
    public static final ComponentMatcher RAW = new ComponentMatcher(ComponentCanonicalizer.RAW, ComponentReferenceCheck.REPORTED_MUST_MATCH);
    /**
     * Compares trait values after normalization: synonyms, case and whitespace, and PCI IDs translated to names.
     */
    public static final ComponentMatcher NORMALIZED = new ComponentMatcher(ComponentCanonicalizer.NORMALIZED, ComponentReferenceCheck.REPORTED_MUST_MATCH);

    /**
     * The matcher with a name, ignoring case: NORMALIZED (also DEFAULT and PCI_AWARE) or RAW (also STRICT).
     * @param name the name; null for NORMALIZED
     * @return the matcher
     * @throws IllegalArgumentException for any other name, so a mistyped name never picks a more lenient matcher
     */
    public static ComponentMatcher named(String name) {
        return switch (Optional.ofNullable(name).orElse("NORMALIZED").trim().toUpperCase(Locale.ROOT)) {
            case "NORMALIZED", "DEFAULT", "PCI_AWARE" -> NORMALIZED;
            case "RAW", "STRICT" -> RAW;
            default -> throw new IllegalArgumentException("Unknown component matcher " + name + "; use NORMALIZED or RAW.");
        };
    }

    private final ComponentCanonicalizer canonicalizer;
    private final ComponentReferenceCheck referenceCheck;

    /**
     * Pairing rules for {@link #differences(MatchResult)}, tried in order: class, manufacturer, and model; then
     * class and serial number.
     */
    private static final List<Set<ASN1ObjectIdentifier>> PAIRING_KEYS = List.of(
            Set.of(TCGObjectIdentifier.tcgTrCatComponentClass,
                    TCGObjectIdentifier.tcgTrCatComponentManufacturer,
                    TCGObjectIdentifier.tcgTrCatComponentModel),
            Set.of(TCGObjectIdentifier.tcgTrCatComponentClass,
                    TCGObjectIdentifier.tcgTrCatComponentSerial));

    /**
     * Creates a matcher that applies the given value translators.
     * @param translators value translators, applied in order
     */
    public ComponentMatcher(List<TraitValueTranslator> translators) {
        this(new ComponentCanonicalizer(translators), ComponentReferenceCheck.REPORTED_MUST_MATCH);
    }

    /**
     * Creates a matcher that compares with the given canonicalizer.
     * @param canonicalizer how traits are translated before comparison
     */
    public ComponentMatcher(ComponentCanonicalizer canonicalizer) {
        this(canonicalizer, ComponentReferenceCheck.REPORTED_MUST_MATCH);
    }

    /**
     * Creates a matcher.
     * @param canonicalizer how traits are translated before comparison
     * @param referenceCheck how reference traits (such as certificate and URI references) of paired components are checked
     */
    public ComponentMatcher(ComponentCanonicalizer canonicalizer, ComponentReferenceCheck referenceCheck) {
        this.canonicalizer = canonicalizer;
        this.referenceCheck = referenceCheck;
    }

    /**
     * Build a matcher from options. Start with {@code ComponentMatcher.configure()}.
     *
     * @param raw compare values exactly as encoded instead of with the {@link #NORMALIZED} translators
     * @param ignoredCategories trait categories to leave out of the comparison, for example
     *                          {@code tcgTrCatComponentRevision}. Class, manufacturer, and model cannot be ignored.
     * @param ignorePcieVpd leave the VPD segment out of PCIe manufacturer, model, and serial values
     * @param referenceCheck certificate reference rule; defaults to {@link ComponentReferenceCheck#REPORTED_MUST_MATCH}
     * @return the matcher
     * @throws IllegalArgumentException if an identity category is ignored
     */
    @Builder(builderMethodName = "configure", builderClassName = "Options")
    @SuppressWarnings("unused") // Called by the Lombok builder.
    private static ComponentMatcher create(boolean raw, @Singular Set<ASN1ObjectIdentifier> ignoredCategories,
                                           boolean ignorePcieVpd, ComponentReferenceCheck referenceCheck) {
        List<TraitValueTranslator> translators = Stream.concat(
                        raw
                        ? Stream.empty()
                        : ComponentCanonicalizer.normalizedTranslators().stream(),

                        ignorePcieVpd
                        ? Stream.<TraitValueTranslator>of(new PcieVpdTranslator())
                        : Stream.empty())
                .toList();
        return new ComponentMatcher(
                new ComponentCanonicalizer(translators, ignoredCategories),
                Optional.ofNullable(referenceCheck).orElse(ComponentReferenceCheck.REPORTED_MUST_MATCH));
    }

    /**
     * How this matcher translates traits.
     * @return the canonicalizer this matcher compares with
     */
    public ComponentCanonicalizer canonicalizer() {
        return canonicalizer;
    }

    /**
     * Checks version 2 components (ComponentIdentifierV2) the same way as {@link #matchV3}.
     * @param expected expected components
     * @param actual actual components
     * @return true if every expected component pairs with an actual component
     */
    public boolean matchV2(List<ComponentIdentifierV2> expected, List<ComponentIdentifierV2> actual) {
        return matchV3(componentsOf(expected), componentsOf(actual));
    }

    /**
     * Check that every expected component pairs with an actual component. Actual may contain additional components.
     * @param expected Expected components.
     * @param actual Actual components.
     * @return true if every expected component is matched.
     */
    public boolean matchV3(List<TraitMap> expected, List<TraitMap> actual) {
        return match(expected, actual).unmatchedExpected().isEmpty();
    }

    /**
     * Pair expected components with actual components one-to-one.
     * @param expected Expected components (as the platform reports them).
     * @param actual Actual components (as the certificate records them).
     * @return The components left unpaired on either side.
     */
    public MatchResult match(List<TraitMap> expected, List<TraitMap> actual) {
        List<CanonicalComponent> candidates = canonicalize(actual);
        Map<Map<CanonicalTrait, Long>, List<Integer>> byHardware = IntStream.range(0, candidates.size()).boxed()
                .collect(Collectors.groupingBy(index -> candidates.get(index).hardware()));
        BitSet claimed = new BitSet(candidates.size());
        List<TraitMap> unmatchedExpected = canonicalize(expected).stream()
                .filter(component -> !claim(component, candidates, byHardware.getOrDefault(component.hardware(), List.of()), claimed))
                .map(CanonicalComponent::source)
                .toList();
        List<TraitMap> unmatchedActual = IntStream.range(0, candidates.size())
                .filter(index -> !claimed.get(index))
                .mapToObj(index -> candidates.get(index).source())
                .toList();
        return new MatchResult(unmatchedExpected, unmatchedActual);
    }

    /**
     * Check that every trait the reported identifiers carry is present in the certified identifiers.
     * Used for platform identifiers, where the certificate may record more than the platform reports.
     * @param reported identifiers as the platform reports them
     * @param certified identifiers as the certificate records them
     * @return true if the certified identifiers include all reported ones
     */
    public boolean covers(TraitMap reported, TraitMap certified) {
        return CanonicalComponent.includes(
                CanonicalComponent.count(canonicalizer.canonicalTraits(certified)),
                CanonicalComponent.count(canonicalizer.canonicalTraits(reported)));
    }

    /**
     * Whether a component can be identified.
     * @param component Component traits.
     * @return true if the component has the class, manufacturer, and model needed to identify it.
     */
    public boolean hasIdentity(TraitMap component) {
        return canonicalizer.canonicalize(component).hasIdentity();
    }

    /**
     * Whether two components are the same component.
     * @param left Component traits.
     * @param right Component traits.
     * @return true if both components can be identified and their class, manufacturer, model, and
     *         serial are equal after this matcher's normalization.
     */
    public boolean sameIdentity(TraitMap left, TraitMap right) {
        return canonicalizer.canonicalize(left).sameIdentity(canonicalizer.canonicalize(right));
    }

    /**
     * Pair the components left over during matching so their differences can be reported. A reported component is
     * paired with the first remaining certificate component that has the same class, manufacturer, and model;
     * components still unpaired are then paired on class and serial number. Each component is paired at most
     * once, and components without the needed traits stay unpaired.
     * @param result result of {@link #match(List, List)}
     * @return one entry per pair, listing the trait categories whose canonical values differ
     */
    public List<ComponentDifference> differences(MatchResult result) {
        List<CanonicalComponent> unpairedExpected = new ArrayList<>(canonicalize(result.unmatchedExpected()));
        List<CanonicalComponent> unpairedActual = new ArrayList<>(canonicalize(result.unmatchedActual()));
        List<ComponentDifference> pairs = new ArrayList<>();
        PAIRING_KEYS.forEach(categories -> {
            Map<Map<CanonicalTrait, Long>, Deque<CanonicalComponent>> byKey = new HashMap<>();
            unpairedActual.forEach(actual -> pairingKey(actual, categories)
                    .ifPresent(key -> byKey.computeIfAbsent(key, unused -> new ArrayDeque<>()).add(actual)));
            List.copyOf(unpairedExpected).forEach(expected -> pairingKey(expected, categories)
                    .map(byKey::get)
                    .map(Deque::pollFirst)
                    .ifPresent(actual -> {
                        unpairedExpected.remove(expected);
                        unpairedActual.remove(actual);
                        pairs.add(difference(expected, actual));
                    }));
        });
        return List.copyOf(pairs);
    }

    private static Optional<Map<CanonicalTrait, Long>> pairingKey(CanonicalComponent component, Set<ASN1ObjectIdentifier> categories) {
        Map<CanonicalTrait, Long> key = component.hardware().entrySet().stream()
                .filter(entry -> categories.contains(entry.getKey().traitCategory()))
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
        boolean complete = categories.stream().allMatch(category -> key.keySet().stream()
                .anyMatch(trait -> category.equals(trait.traitCategory()) && !isBlank(trait)));
        return complete ? Optional.of(key) : Optional.empty();
    }

    private static boolean isBlank(CanonicalTrait trait) {
        return Optional.ofNullable(trait.traitValue())
                .map(ASN1Utils::toDisplayString)
                .map(String::isBlank)
                .orElse(true);
    }

    private static ComponentDifference difference(CanonicalComponent expected, CanonicalComponent actual) {
        List<TraitDifference> differences = Stream.concat(expected.hardware().keySet().stream(), actual.hardware().keySet().stream())
                .map(CanonicalTrait::traitCategory)
                .distinct()
                .sorted(Comparator.comparing(ASN1ObjectIdentifier::getId))
                .filter(category -> !inCategory(expected.hardware(), category).equals(inCategory(actual.hardware(), category)))
                .map(category -> new TraitDifference(category, displayValues(expected.source(), category),
                        displayValues(actual.source(), category)))
                .toList();
        return new ComponentDifference(expected.source(), actual.source(), differences);
    }

    private static Map<CanonicalTrait, Long> inCategory(Map<CanonicalTrait, Long> traits, ASN1ObjectIdentifier category) {
        return traits.entrySet().stream()
                .filter(entry -> category.equals(entry.getKey().traitCategory()))
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
    }

    private static List<String> displayValues(TraitMap component, ASN1ObjectIdentifier category) {
        return TraitCollection.from(ComponentIdentifierV2Converter.normalizeTraitMap(component)).stream()
                .filter(trait -> category.equals(trait.getTraitCategory()))
                .map(trait -> ASN1Utils.toDisplayString(trait.getTraitValue()))
                .toList();
    }

    private boolean claim(CanonicalComponent expected, List<CanonicalComponent> candidates, List<Integer> sameHardware,
                          BitSet claimed) {
        Optional<Integer> pick = sameHardware.stream()
                .filter(index -> !claimed.get(index) && referenceCheck.accepts(expected, candidates.get(index)))
                .findFirst();
        pick.ifPresent(claimed::set);
        return pick.isPresent();
    }

    private List<CanonicalComponent> canonicalize(List<TraitMap> components) {
        return Optional.ofNullable(components).orElse(List.of()).stream()
                .map(canonicalizer::canonicalize)
                .toList();
    }

    private static List<TraitMap> componentsOf(List<ComponentIdentifierV2> components) {
        return PlatformConfigurationNormalizer.componentsForValidation(
                PlatformConfigurationV2.builder().componentIdentifiers(components).build());
    }

    /**
     * Components left unpaired by {@link #match(List, List)}.
     * @param unmatchedExpected Expected components with no distinct matching actual component.
     * @param unmatchedActual Actual components not paired with any expected component.
     */
    public record MatchResult(List<TraitMap> unmatchedExpected, List<TraitMap> unmatchedActual) {
        /**
         * Copies the lists, so the result cannot change after it is made.
         */
        public MatchResult {
            unmatchedExpected = List.copyOf(unmatchedExpected);
            unmatchedActual = List.copyOf(unmatchedActual);
        }

        /**
         * Whether every component was paired.
         * @return true if no component is left unmatched on either side
         */
        public boolean complete() {
            return unmatchedExpected.isEmpty() && unmatchedActual.isEmpty();
        }
    }
}
