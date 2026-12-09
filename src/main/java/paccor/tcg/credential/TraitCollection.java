package paccor.tcg.credential;

import com.fasterxml.jackson.annotation.JsonClassDescription;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import lombok.NonNull;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERSequence;

/**
 * The traits of a TraitMap in their order, as a list:
 * <pre>{@code
 * SEQUENCE (SIZE (1..MAX)) OF Trait
 * }</pre>
 */
@JsonClassDescription("Ordered flat collection of Trait entries.")
public final class TraitCollection extends ASN1Object implements Iterable<Trait<?, ?>> {
    private final List<Trait<?, ?>> traits;

    /**
     * Creates a collection.
     * @param traits the traits; null for none
     */
    public TraitCollection(List<? extends Trait<?, ?>> traits) {
        this.traits = List.copyOf(traits != null ? traits : List.of());
    }

    /**
     * An empty collection.
     * @return the collection
     */
    public static TraitCollection empty() {
        return new TraitCollection(List.of());
    }

    /**
     * The traits of a TraitMap.
     * @param map the map, possibly null
     * @return the collection; empty for null
     */
    public static TraitCollection from(TraitMap map) {
        return map == null ? empty() : new TraitCollection(map.flattenTraits());
    }

    /**
     * A collection of traits.
     * @param traits the traits; null for none
     * @return the collection
     */
    public static TraitCollection fromTraits(List<? extends Trait<?, ?>> traits) {
        return new TraitCollection(traits);
    }

    /**
     * The traits.
     * @return an unmodifiable list
     */
    public List<Trait<?, ?>> asList() {
        return traits;
    }

    /**
     * The number of traits.
     * @return the count
     */
    public int size() {
        return traits.size();
    }

    /**
     * Whether there are no traits.
     * @return true if empty
     */
    public boolean isEmpty() {
        return traits.isEmpty();
    }

    /**
     * A trait by position.
     * @param index the position
     * @return the trait
     */
    public Trait<?, ?> get(int index) {
        return traits.get(index);
    }

    /**
     * The traits as a stream.
     * @return the stream
     */
    public Stream<Trait<?, ?>> stream() {
        return traits.stream();
    }

    /**
     * A collection with one more trait.
     * @param trait the trait; ignored if null
     * @return the new collection
     */
    public TraitCollection append(Trait<?, ?> trait) {
        if (trait == null) return this;
        return appendAll(fromTraits(List.of(trait)));
    }

    /**
     * A collection with the traits of another added.
     * @param other the other collection, possibly null
     * @return the new collection
     */
    public TraitCollection appendAll(TraitCollection other) {
        if (other == null || other.isEmpty()) return this;
        List<Trait<?, ?>> combined = new ArrayList<>(traits);
        combined.addAll(other.traits);
        return new TraitCollection(combined);
    }

    /**
     * The first trait of a class.
     * @param <T> the trait class
     * @param traitType the class
     * @return the trait, if there is one
     */
    public <T extends Trait<?, ?>> Optional<T> firstTrait(Class<T> traitType) {
        return traits.stream()
                .filter(traitType::isInstance)
                .map(traitType::cast)
                .findFirst();
    }

    /**
     * The value of the first trait of a class.
     * @param <TraitValueType> the type of the traitValue
     * @param <TraitType> the trait class
     * @param traitType the class
     * @return the value, if there is such a trait
     */
    public <TraitValueType extends ASN1Object, TraitType extends Trait<TraitValueType, TraitType>> Optional<TraitValueType> firstTraitValue(Class<TraitType> traitType) {
        return firstTrait(traitType)
                .map(TraitType::getTraitValue);
    }

    /**
     * The traits of a class.
     * @param <T> the trait class
     * @param traitType the class
     * @return the traits, in order
     */
    public <T extends Trait<?, ?>> List<T> traits(Class<T> traitType) {
        return stream()
                .filter(traitType::isInstance)
                .map(traitType::cast)
                .toList();
    }

    /**
     * Whether a trait has a category.
     * @param category the traitCategory
     * @return true if one does
     */
    public boolean containsCategory(ASN1ObjectIdentifier category) {
        return traits.stream()
                .map(Trait::getTraitCategory)
                .anyMatch(category::equals);
    }

    /**
     * The first trait with a category.
     * @param category the traitCategory
     * @return the trait, if there is one
     */
    public Optional<Trait<?, ?>> firstWithCategory(ASN1ObjectIdentifier category) {
        return stream()
                .filter(trait -> category.equals(trait.getTraitCategory()))
                .findFirst();
    }

    /**
     * The first trait with a category, if it is of a class.
     * @param <T> the trait class
     * @param category the traitCategory
     * @param traitType the class
     * @return the trait, if the first with the category is of the class
     */
    public <T extends Trait<?, ?>> Optional<T> firstWithCategory(ASN1ObjectIdentifier category, Class<T> traitType) {
        return firstWithCategory(category)
                .filter(traitType::isInstance)
                .map(traitType::cast);
    }

    /**
     * The value, as text, of the first trait with a category.
     * @param category the traitCategory
     * @return the value's text, if there is such a trait
     */
    public Optional<String> firstStringWithCategory(ASN1ObjectIdentifier category) {
        return firstWithCategory(category)
                .map(Trait::getTraitValue)
                .map(Object::toString);
    }

    /**
     * Whether this collection contains every trait of another, counting repeats.
     * @param other the other collection
     * @return true if each of its traits is matched by a distinct trait here
     */
    public boolean containsAll(TraitCollection other) {
        if(this == other) return true;
        if(other == null) return false;
        List<Trait<?, ?>> copy = new ArrayList<>(traits);
        return other.traits.stream().allMatch(trait -> {
            // Find the first item that matches semantically
            return copy.stream()
                    .filter(trait::equals)
                    .findFirst()
                    // If found, remove it from the copy and return true to allMatch
                    .map(copy::remove)
                    .orElse(false);
        });
    }

    /**
     * The traits of the allowed classes.
     * @param allowedTypes the trait classes to keep
     * @return the new collection
     */
    public TraitCollection filter(Set<Class<? extends Trait<?, ?>>> allowedTypes) {
        return new TraitCollection(traits.stream()
                .filter(t -> allowedTypes.contains(t.getClass()))
                .toList());
    }

    /**
     * The traits as a TraitMap.
     * @return the map
     */
    public TraitMap toTraitMap() {
        return TraitMap.fromTraits(traits);
    }

    @Override
    public ASN1Primitive toASN1Primitive() {
        return new DERSequence(ASN1Utils.toASN1EncodableVector(traits));
    }

    /**
     * Parses a sequence of traits, each read as the class its traitId registers.
     * @param seq the sequence, possibly null
     * @return the collection; empty for null
     * @throws IllegalArgumentException if the sequence has too many elements
     */
    public static TraitCollection fromASN1Sequence(ASN1Sequence seq) {
        if (seq == null) return empty();
        Definitions.checkCollectionSize(seq);
        List<Trait<?, ?>> list = new ArrayList<>();
        for (int i = 0; i < seq.size(); i++) {
            ASN1Sequence traitSeq = ASN1Utils.getSequence(seq.getObjectAt(i));
            ASN1ObjectIdentifier traitId = ASN1Utils.getOID(traitSeq.getObjectAt(0));
            Class<? extends Trait<?, ?>> traitClass = TraitId.getTraitClassForId(traitId);
            list.add(Trait.getInstance(traitSeq, (Class) traitClass));
        }
        return new TraitCollection(list);
    }

    /**
     * Casts or parses an object as a TraitCollection.
     * @param obj a TraitCollection, a TraitMap, or an ASN.1 sequence of traits
     * @return the collection; null for null
     * @throws IllegalArgumentException if the object is none of these
     */
    public static TraitCollection getInstance(Object obj) {
        if (obj == null || obj instanceof TraitCollection) {
            return (TraitCollection) obj;
        }
        if (obj instanceof ASN1Sequence) {
            return fromASN1Sequence((ASN1Sequence) obj);
        }
        if (obj instanceof TraitMap map) {
            return from(map);
        }
        throw new IllegalArgumentException("Unknown object type: " + obj.getClass().getName());
    }

    @NonNull
    @Override
    public Iterator<Trait<?, ?>> iterator() {
        return traits.iterator();
    }

    @Override
    public String toString() {
        return traits.toString();
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) return true;
        if (!(obj instanceof TraitCollection other)) return false;
        return traits.equals(other.traits);
    }

    @Override
    public int hashCode() {
        return traits.hashCode();
    }
}
