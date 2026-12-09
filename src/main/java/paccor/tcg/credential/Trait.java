package paccor.tcg.credential;

import com.fasterxml.jackson.annotation.JsonClassDescription;
import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;
import jakarta.validation.constraints.NotNull;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;
import lombok.Getter;
import lombok.NonNull;
import lombok.ToString;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTF8String;
import paccor.json.JsonUtils;
import paccor.json.ObjectMapperFactory;
import paccor.json.TraitDeserializer;
import tools.jackson.databind.JsonNode;

/**
 * <pre>{@code
 * Trait ::= SEQUENCE {
 *      traitId TRAIT.&amp;id({TraitSet}), -- Specifies the traitValue encoding
 *      traitCategory OBJECT IDENTIFIER, -- Identifies the information category contained in traitValue
 *      traitRegistry OBJECT IDENTIFIER, -- Identifies the registry used to match against the traitValue
 *      description [0] IMPLICIT UTF8String (SIZE (1..STRMAX)) OPTIONAL,
 *      descriptionURI [1] IMPLICIT IA5String (SIZE (1..URIMAX)) OPTIONAL,
 *      traitValue OCTET STRING ( CONTAINING TRAIT.&amp;TraitValueType({TraitSet}{&#064;traitId } ) ENCODED BY der) }
 * }
 *
 * TRAIT ::= CLASS {
 *      &amp;id OBJECT IDENTIFIER UNIQUE,
 *      &amp;TraitValueType }
 *      WITH SYNTAX {
 *      SYNTAX &amp;TraitValueType
 *      IDENTIFIED BY &amp;id }
 *
 * TraitSet TRAIT ::= {...}
 * }</pre>
 * @param <TraitValueType> the type of the traitValue
 * @param <TraitType>      the subclass of Trait that has a traitValue of type TraitValueType
 */
@Getter
@JsonClassDescription("Polymorphic trait object resolved by traitId, supported alias property names, or traitCategory.")
@JsonFormat(with = JsonFormat.Feature.ACCEPT_CASE_INSENSITIVE_PROPERTIES)
@JsonIgnoreProperties(ignoreUnknown = true)
@ToString
public abstract class Trait<TraitValueType extends ASN1Object, TraitType extends Trait<TraitValueType, TraitType>> extends ASN1Object {
    /**
     * The fewest elements a Trait sequence has: traitId, traitCategory, traitRegistry and traitValue.
     */
    public static final int MIN_SEQUENCE_SIZE = 4;
    private static final int MAX_SEQUENCE_SIZE = 6;

    @JsonPropertyDescription("Concrete trait implementation type used internally for trait instantiation.")
    @NonNull
    private final Class<TraitType> traitType;
    @JsonPropertyDescription("OID that identifies the trait type and expected traitValue encoding.")
    @NonNull
    @NotNull
    private final ASN1ObjectIdentifier traitId;
    @JsonPropertyDescription("OID identifying the information category represented by this trait.")
    @NonNull
    @NotNull
    private final ASN1ObjectIdentifier traitCategory;
    @JsonPropertyDescription("OID identifying the registry used for interpreting the trait value.")
    @NonNull
    @NotNull
    private final ASN1ObjectIdentifier traitRegistry;
    @JsonPropertyDescription("Optional human-readable description.")
    private final ASN1UTF8String description;
    @JsonPropertyDescription("Optional URI pointing to external descriptive content.")
    private final ASN1IA5String descriptionURI;
    @JsonPropertyDescription("Trait value. In JSON this may also be supplied through a trait-specific alias property instead of traitValue.")
    @NonNull
    @NotNull
    private final TraitValueType traitValue;

    /**
     * Creates a new Trait.
     * @param traitType the trait type
     * @param traitId the trait ID
     * @param traitCategory the trait category
     * @param traitRegistry the trait registry
     * @param description the description
     * @param descriptionURI the description URI
     * @param traitValue the trait value
     */
    public Trait(
            @NonNull Class<TraitType> traitType,
            @NonNull ASN1ObjectIdentifier traitId,
            @NonNull ASN1ObjectIdentifier traitCategory,
            @NonNull ASN1ObjectIdentifier traitRegistry,
            ASN1UTF8String description,
            ASN1IA5String descriptionURI,
            @NonNull TraitValueType traitValue) {
        this.traitType = traitType;
        this.traitId = traitId;
        this.traitCategory = traitCategory;
        this.traitRegistry = traitRegistry;
        this.description = description;
        this.descriptionURI = descriptionURI;
        this.traitValue = traitValue;
    }

    /**
     * Creates a new Trait with no fields set.
     */
    public Trait() {
        this.traitType = null;
        this.traitId = null;
        this.traitCategory = null;
        this.traitRegistry = null;
        this.description = null;
        this.descriptionURI = null;
        this.traitValue = null;
    }

    /**
     * Creates a trait from a builder.
     * @param b the builder
     */
    protected Trait(TraitBuilder<TraitValueType, TraitType, ?, ?> b) {
        this.traitType = b.traitType;
        this.traitId = b.traitId;
        this.traitCategory = b.traitCategory;
        this.traitRegistry = b.traitRegistry;
        this.description = b.description;
        this.descriptionURI = b.descriptionURI;
        this.traitValue = b.traitValue;
    }

    /**
     * Attempts to transform the provided object into a subclass of Trait given the supplied methods.
     *
     * @param obj              the object to parse
     * @param traitType        Class object type of Trait
     * @param asn1Converter    method to convert generic traitValue to expected TraitValueType
     * @param jsonConverter    method to convert the node to expected TraitValueType
     * @param <TraitValueType> the type of the traitValue
     * @param <TraitType>      the subclass of Trait expected that defines its traitValue to have type TraitValueType
     * @return Trait
     */
    public static <TraitValueType extends ASN1Object, TraitType extends Trait<TraitValueType, TraitType>> TraitType getInstance(Object obj, @NonNull Class<TraitType> traitType, @NonNull Function<ASN1Sequence, TraitType> asn1Converter, @NonNull Function<JsonNode, TraitType> jsonConverter) {
        if (obj == null) {
            return null;
        }

        if (traitType.isInstance(obj)) {
            return traitType.cast(obj);
        } else if (ASN1Utils.isSequence(obj)) {
            return asn1Converter.apply(ASN1Utils.getSequence(obj));
        } else if (obj instanceof JsonNode node) {
            return jsonConverter.apply(node);
        }

        throw new IllegalArgumentException("Cannot cast object to " + traitType.getName());
    }

    /**
     * Create a trait of a registered class, as {@link TraitId} registers it.
     * @param obj ASN.1, JSON, or trait input
     * @param clazz trait class
     * @param <TraitType> trait type
     * @return the trait, or null for null input
     * @throws IllegalArgumentException if no factory is registered for the class
     */
    public static <TraitType extends Trait<?, ?>> TraitType getInstance(Object obj, Class<TraitType> clazz) {
        Function<Object, ? extends Trait<?, ?>> factory = TraitId.factoryFor(clazz)
                .orElseThrow(() -> new IllegalArgumentException("No trait factory is registered for " + clazz));
        return clazz.cast(factory.apply(obj));
    }

    /**
     * @return This object as an ASN1Sequence
     */
    @Override
    public ASN1Primitive toASN1Primitive() {
        ASN1EncodableVector vec = new ASN1EncodableVector();
        vec.add(this.traitId);
        vec.add(this.traitCategory);
        vec.add(this.traitRegistry);
        if (this.description != null) {
            vec.add(new DERTaggedObject(false, 0, this.description));
        }
        if (this.descriptionURI != null) {
            vec.add(new DERTaggedObject(false, 1, this.descriptionURI));
        }
        vec.add(this.traitValue);
        return new DERSequence(vec);
    }

    /**
     * Test if two traits are equal.
     * @param o Object to compare to.
     * @return true if equal. Otherwise, false.
     */
    @Override
    public boolean equals(final Object o) {
        if (o == this) return true;
        if (o == null) return false;
        if (!(o instanceof Trait<?, ?> other)) return false;
        if (!other.canEqual(this)) return false;

        return Objects.equals(getClass(), other.getClass())
                && Objects.equals(getTraitId(), other.getTraitId())
                && Objects.equals(getTraitCategory(), other.getTraitCategory())
                && Objects.equals(getTraitRegistry(), other.getTraitRegistry())
                && Objects.equals(getTraitValue(), other.getTraitValue());
    }

    /**
     * Test if two traits are semantically equal.
     * @param other Trait to compare to.
     * @return true if equal. Otherwise, false.
     */
    protected boolean canEqual(final Object other) {
        return other instanceof Trait;
    }

    /**
     * Calculate a hash code for this trait.
     * @return hash code
     */
    @Override
    public int hashCode() {
        return Objects.hash(getClass(), getTraitId(), getTraitCategory(), getTraitRegistry(), getTraitValue());
    }

    /**
     * Builds a trait. Subclasses supply the trait type and how its value is read.
     * @param <TraitValueType> the type of the traitValue
     * @param <TraitType> the trait class
     * @param <C> the class being built
     * @param <B> the builder class
     */
    public static abstract class TraitBuilder<TraitValueType extends ASN1Object, TraitType extends Trait<TraitValueType, TraitType>, C extends Trait<TraitValueType, TraitType>, B extends TraitBuilder<TraitValueType, TraitType, C, B>> {

        /**
         * Creates the builder.
         */
        protected TraitBuilder() {
        }

        private Class<TraitType> traitType;
        private ASN1ObjectIdentifier traitId;
        private ASN1ObjectIdentifier traitCategory;
        private ASN1ObjectIdentifier traitRegistry;
        private ASN1UTF8String description;
        private ASN1IA5String descriptionURI;
        private TraitValueType traitValue;

        private static <TraitValueType extends ASN1Object, TraitType extends Trait<TraitValueType, TraitType>> void $fillValuesFromInstanceIntoBuilder(Trait<TraitValueType, TraitType> instance, TraitBuilder<TraitValueType, TraitType, ?, ?> b) {
            b.traitType(instance.traitType);
            b.traitId(instance.traitId);
            b.traitCategory(instance.traitCategory);
            b.traitRegistry(instance.traitRegistry);
            b.description(instance.description);
            b.descriptionURI(instance.descriptionURI);
            b.traitValue(instance.traitValue);
        }

        /**
         * Add any object to traitValue using the supplied conversion method.
         *
         * @param obj              the object to parse
         * @param conversionMethod method to convert generic traitValue to expected TraitValueType
         * @return TraitBuilder
         */
        public final B traitValueGetInstance(final Object obj, @NonNull final Function<Object, TraitValueType> conversionMethod) {
            this.traitValue = conversionMethod.apply(obj);
            return self();
        }

        /**
         * Parse elements from the given sequence. Convert the traitValue using the supplied method.
         *
         * @param seq              ASN1Sequence to parse
         * @param conversionMethod Function to convert the trait value in the sequence to a relevant TraitValueType.
         * @return TraitBuilder
         */
        public final B fromASN1Sequence(@NonNull final ASN1Sequence seq, @NonNull final Function<Object, TraitValueType> conversionMethod) {
            Definitions.warnOnExtraElements(seq, Trait.MAX_SEQUENCE_SIZE, Trait.class);
            if (seq.size() < Trait.MIN_SEQUENCE_SIZE) {
                throw new IllegalArgumentException("Bad sequence size: " + seq.size());
            }

            List<ASN1Object> untaggedElements = ASN1Utils.requireUntagged(seq, MIN_SEQUENCE_SIZE);

            this.traitId = ASN1ObjectIdentifier.getInstance(untaggedElements.get(0));
            this.traitCategory = ASN1ObjectIdentifier.getInstance(untaggedElements.get(1));
            this.traitRegistry = ASN1ObjectIdentifier.getInstance(untaggedElements.get(2));
            this.traitValueGetInstance(untaggedElements.get(3), conversionMethod);


            ASN1Utils.parseTaggedElements(seq).forEach((key, value) -> {
                switch (key) {
                    case 0 -> this.description(ASN1Utils.getUTF8String(value));
                    case 1 -> this.descriptionURI(ASN1Utils.getIA5String(value));
                    default -> {
                    }
                }
            });
            return self();
        }

        /**
         * Copy all standard elements from the given trait.
         *
         * @param trait Trait object
         * @return TraitBuilder
         */
        public final B cloneTraitDescriptors(@NonNull final Trait<?, ?> trait) {
            this.traitId = trait.getTraitId();
            this.traitCategory = trait.getTraitCategory();
            this.traitRegistry = trait.getTraitRegistry();
            this.description = trait.getDescription();
            this.descriptionURI = trait.getDescriptionURI();
            return self();
        }

        /**
         * Reads traitId, traitCategory, traitRegistry, description and descriptionURI from a trait's JSON; absent or blank
         * ones are left as they are.
         * @param node the trait's JSON
         * @return this builder
         */
        public final B deserializeTraitDescriptors(final JsonNode node) {
            JsonUtils.get(node, false, "traitId")
                    .filter(JsonNode::isString)
                    .filter(textNode -> !textNode.stringValue().isBlank())
                    .map(textNode -> ObjectMapperFactory.fromJsonNode(textNode, ASN1ObjectIdentifier.class))
                    .ifPresent(this::traitId);
            JsonUtils.get(node, false, "traitCategory")
                    .filter(JsonNode::isString)
                    .filter(textNode -> !textNode.stringValue().isBlank())
                    .map(textNode -> ObjectMapperFactory.fromJsonNode(textNode, ASN1ObjectIdentifier.class))
                    .ifPresent(this::traitCategory);
            JsonUtils.get(node, false, "traitRegistry")
                    .filter(JsonNode::isString)
                    .filter(textNode -> !textNode.stringValue().isBlank())
                    .map(textNode -> ObjectMapperFactory.fromJsonNode(textNode, ASN1ObjectIdentifier.class))
                    .ifPresent(this::traitRegistry);
            JsonUtils.get(node, false, "description")
                    .filter(JsonNode::isString)
                    .filter(textNode -> !textNode.stringValue().isBlank())
                    .map(textNode -> ObjectMapperFactory.fromJsonNode(textNode, ASN1UTF8String.class))
                    .ifPresent(this::description);
            JsonUtils.get(node, false, "descriptionURI")
                    .filter(JsonNode::isString)
                    .filter(textNode -> !textNode.stringValue().isBlank())
                    .map(textNode -> ObjectMapperFactory.fromJsonNode(textNode, ASN1IA5String.class))
                    .ifPresent(this::descriptionURI);
            return self();
        }

        /**
         * Sets the trait class.
         * @param traitType the class
         * @return this builder
         */
        public B traitType(@NonNull Class<TraitType> traitType) {
            this.traitType = traitType;
            return self();
        }

        /**
         * Sets traitId.
         * @param traitId the OID that specifies the traitValue encoding
         * @return this builder
         */
        public B traitId(@NonNull ASN1ObjectIdentifier traitId) {
            this.traitId = traitId;
            return self();
        }

        /**
         * Sets traitCategory.
         * @param traitCategory the OID of the information category of the traitValue
         * @return this builder
         */
        public B traitCategory(@NonNull ASN1ObjectIdentifier traitCategory) {
            this.traitCategory = traitCategory;
            return self();
        }

        /**
         * Sets traitRegistry.
         * @param traitRegistry the OID of the registry used to match against the traitValue
         * @return this builder
         */
        public B traitRegistry(@NonNull ASN1ObjectIdentifier traitRegistry) {
            this.traitRegistry = traitRegistry;
            return self();
        }

        /**
         * Sets description.
         * @param description the description
         * @return this builder
         */
        public B description(ASN1UTF8String description) {
            this.description = description;
            return self();
        }

        /**
         * Sets description.
         * @param description the description, as text
         * @return this builder
         */
        public B description(String description) {
            return this.description(new DERUTF8String(description));
        }

        /**
         * Sets descriptionURI.
         * @param descriptionURI the URI
         * @return this builder
         */
        public B descriptionURI(ASN1IA5String descriptionURI) {
            this.descriptionURI = descriptionURI;
            return self();
        }

        /**
         * Sets descriptionURI.
         * @param descriptionURI the URI, as text
         * @return this builder
         */
        public B descriptionURI(String descriptionURI) {
            return this.descriptionURI(new DERIA5String(descriptionURI));
        }

        /**
         * Sets traitValue.
         * @param traitValue the value
         * @return this builder
         */
        public B traitValue(@NonNull TraitValueType traitValue) {
            this.traitValue = traitValue;
            return self();
        }

        /**
         * Sets traitValue from a trait's JSON: the value under {@code traitValue} or a registered alias.
         * @param node the trait's JSON
         * @param traitValueType the class to read the value as
         * @return this builder
         */
        public B traitValue(JsonNode node, Class<TraitValueType> traitValueType) {
            JsonNode valueNode = TraitDeserializer.checkTraitValueAliases(node);
            this.traitValue(ObjectMapperFactory.fromJsonNode(valueNode, traitValueType));
            return self();
        }

        /**
         * Sets traitValue from a trait's JSON, reading the value as one class and converting it.
         * @param node the trait's JSON
         * @param traitValueType the class to read the value as
         * @param conversionMethod converts the value to the traitValue type
         * @return this builder
         */
        public B traitValue(JsonNode node, Class<?> traitValueType, @NonNull final Function<Object, TraitValueType> conversionMethod) {
            JsonNode valueNode = TraitDeserializer.checkTraitValueAliases(node);
            this.traitValueGetInstance(ObjectMapperFactory.fromJsonNode(valueNode, traitValueType), conversionMethod);
            return self();
        }

        /**
         * Copies a trait's fields into this builder, for {@code toBuilder()}.
         * @param instance the trait
         * @return this builder
         */
        @SuppressWarnings("unused") // Called by the Lombok builder.
        protected B $fillValuesFrom(C instance) {
            TraitBuilder.$fillValuesFromInstanceIntoBuilder(instance, this);
            return self();
        }

        /**
         * This builder, as its own class.
         * @return this builder
         */
        protected abstract B self();

        /**
         * Builds the trait.
         * @return the trait
         */
        public abstract C build();

        public String toString() {
            return "Trait.TraitBuilder(super=" + super.toString() + ", traitType=" + this.traitType + ", traitId=" + this.traitId + ", traitCategory=" + this.traitCategory + ", traitRegistry=" + this.traitRegistry + ", description=" + this.description + ", descriptionURI=" + this.descriptionURI + ", traitValue=" + this.traitValue + ")";
        }
    }
}
