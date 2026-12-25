package paccor.normalization;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.normalization.decode.RegistryFieldTranslator;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.Trait;
import paccor.tcg.credential.TraitCollection;
import paccor.tcg.credential.TraitMap;

/**
 * Converts components to their canonical form by applying value translators to every trait.
 */
public final class ComponentCanonicalizer {
    private static final Set<ASN1ObjectIdentifier> STRING_SYNONYM_CATEGORIES = Set.of(
            TCGObjectIdentifier.tcgTrCatPlatformManufacturer,
            TCGObjectIdentifier.tcgTrCatPlatformModel,
            TCGObjectIdentifier.tcgTrCatPlatformSerial,
            TCGObjectIdentifier.tcgTrCatComponentManufacturer,
            TCGObjectIdentifier.tcgTrCatComponentModel,
            TCGObjectIdentifier.tcgTrCatComponentSerial,
            TCGObjectIdentifier.tcgTrCatComponentRevision
    );

    private static final Set<ASN1ObjectIdentifier> CASE_INSENSITIVE_CATEGORIES = Set.of(
            TCGObjectIdentifier.tcgTrCatPlatformManufacturer,
            TCGObjectIdentifier.tcgTrCatPlatformModel,
            TCGObjectIdentifier.tcgTrCatComponentManufacturer,
            TCGObjectIdentifier.tcgTrCatComponentModel
    );

    /**
     * Categories whose traits reference another certificate rather than describe the hardware.
     */
    public static final Set<ASN1ObjectIdentifier> REFERENCE_CATEGORIES = Set.of(
            TCGObjectIdentifier.tcgTrCatEkCertificate,
            TCGObjectIdentifier.tcgTrCatIakCertificate,
            TCGObjectIdentifier.tcgTrCatIdevidCertificate,
            TCGObjectIdentifier.tcgTrCatDiceCertificate,
            TCGObjectIdentifier.tcgTrCatSpdmCertificate,
            TCGObjectIdentifier.tcgTrCatPemCertificate,
            TCGObjectIdentifier.tcgTrCatPlatformCertificate,
            TCGObjectIdentifier.tcgTrCatDeltaPlatformCertificate,
            TCGObjectIdentifier.tcgTrCatRebasePlatformCertificate,
            TCGObjectIdentifier.tcgTrCatGenericCertificate
    );

    /**
     * Categories that identify a component. Delta materialization and component pairing depend on them.
     */
    public static final Set<ASN1ObjectIdentifier> REQUIRED_IDENTITY_CATEGORIES = Set.of(
            TCGObjectIdentifier.tcgTrCatComponentClass,
            TCGObjectIdentifier.tcgTrCatComponentManufacturer,
            TCGObjectIdentifier.tcgTrCatComponentModel
    );

    /**
     * No translation: values compare exactly as encoded.
     */
    public static final ComponentCanonicalizer RAW = new ComponentCanonicalizer(List.of());

    /**
     * Synonym, case, whitespace, and component class registry field translation.
     */
    public static final ComponentCanonicalizer NORMALIZED = new ComponentCanonicalizer(normalizedTranslators());

    private final List<TraitValueTranslator> translators;
    private final Set<ASN1ObjectIdentifier> ignoredCategories;

    /**
     * Creates a canonicalizer that drops no trait categories.
     * @param translators value translators, applied in order
     */
    public ComponentCanonicalizer(List<TraitValueTranslator> translators) {
        this(translators, Set.of());
    }

    /**
     * Creates a canonicalizer.
     * @param translators value translators, applied in order
     * @param ignoredCategories trait categories to drop before comparison, so an ignored trait compares the
     *                          same as an absent one
     * @throws IllegalArgumentException if a category in {@link #REQUIRED_IDENTITY_CATEGORIES} is ignored
     */
    public ComponentCanonicalizer(List<TraitValueTranslator> translators, Set<ASN1ObjectIdentifier> ignoredCategories) {
        this.translators = List.copyOf(Optional.ofNullable(translators).orElse(List.of()));
        this.ignoredCategories = Set.copyOf(Optional.ofNullable(ignoredCategories).orElse(Set.of()));
        this.ignoredCategories.stream()
                .filter(REQUIRED_IDENTITY_CATEGORIES::contains)
                .findFirst()
                .ifPresent(category -> {
                    throw new IllegalArgumentException("Component identity category cannot be ignored: " + category);
                });
    }

    /**
     * The translators of the normalized comparison.
     * @return a new list of the translators used by {@link #NORMALIZED}: synonym, case, and whitespace
     *         normalization followed by the translation of the fields of the PCIe, Storage and SMBIOS component class
     *         registries
     */
    public static List<TraitValueTranslator> normalizedTranslators() {
        return List.of(
                new StringSynonymTranslator(STRING_SYNONYM_CATEGORIES, CASE_INSENSITIVE_CATEGORIES),
                new RegistryFieldTranslator());
    }

    /**
     * The value translators.
     * @return the translators, in application order
     */
    public List<TraitValueTranslator> translators() {
        return translators;
    }

    /**
     * The trait categories this canonicalizer ignores.
     * @return the trait categories dropped before comparison
     */
    public Set<ASN1ObjectIdentifier> ignoredCategories() {
        return ignoredCategories;
    }

    /**
     * Translates a component's traits for comparison.
     * @param component component traits
     * @return the component with every trait translated and split into hardware and reference traits
     */
    public CanonicalComponent canonicalize(TraitMap component) {
        Map<Boolean, List<CanonicalTrait>> byReference = canonicalTraits(component).stream()
                .collect(Collectors.partitioningBy(trait -> REFERENCE_CATEGORIES.contains(trait.traitCategory())));
        return new CanonicalComponent(
                component,
                CanonicalComponent.count(byReference.get(false)),
                CanonicalComponent.count(byReference.get(true)));
    }

    /**
     * Translates traits for comparison. A {@link ComponentAwareTranslator} translates them as traits of the component
     * they make up.
     * @param traits trait map
     * @return every trait that is not in an ignored category, translated, in order
     */
    public List<CanonicalTrait> canonicalTraits(TraitMap traits) {
        TraitMap component = ComponentIdentifierV2Converter.normalizeTraitMap(traits);
        List<TraitValueTranslator> componentTranslators = translators.stream()
                .map(translator -> forComponent(translator, component))
                .toList();
        return TraitCollection.from(component).stream()
                .filter(Objects::nonNull)
                .filter(trait -> !ignoredCategories.contains(trait.getTraitCategory()))
                .map(trait -> canonicalTrait(trait, componentTranslators))
                .toList();
    }

    private static TraitValueTranslator forComponent(TraitValueTranslator translator, TraitMap component) {
        try {
            return translator instanceof ComponentAwareTranslator aware && component != null
                    ? aware.forComponent(component)
                    : translator;
        } catch (RuntimeException ignored) {
            // Fallback if translation had an issue.
            return translator;
        }
    }

    private static CanonicalTrait canonicalTrait(Trait<?, ?> trait, List<TraitValueTranslator> translators) {
        return new CanonicalTrait(
                trait.getTraitId(),
                trait.getTraitCategory(),
                trait.getTraitRegistry(),
                translate(translators, trait.getTraitId(), trait.getTraitCategory(), trait.getTraitRegistry(),
                        trait.getTraitValue()));
    }

    private static ASN1Object translate(List<TraitValueTranslator> translators, ASN1ObjectIdentifier traitId,
                                        ASN1ObjectIdentifier category, ASN1ObjectIdentifier registry,
                                        ASN1Object rawValue) {
        ASN1Object current = rawValue;
        for (TraitValueTranslator translator : translators) {
            current = translateOne(translator, traitId, category, registry, current);
        }
        return current;
    }

    private static ASN1Object translateOne(TraitValueTranslator translator, ASN1ObjectIdentifier traitId,
                                           ASN1ObjectIdentifier category, ASN1ObjectIdentifier registry, ASN1Object value) {
        try {
            return translator.supports(traitId, category, registry)
                    ? Optional.ofNullable(translator.translate(traitId, category, registry, value)).orElse(value)
                    : value;
        } catch (RuntimeException ignored) {
            // Fallback if translation had an issue.
            return value;
        }
    }
}
