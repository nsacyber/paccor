package paccor.tcg.credential;

import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.ToString;
import lombok.experimental.SuperBuilder;
import lombok.extern.jackson.Jacksonized;
import org.bouncycastle.asn1.ASN1Sequence;
import tools.jackson.databind.JsonNode;

/**
 * <pre>{@code
 * EntityGeoLocationTrait TRAIT ::= {
 *      SYNTAX EntityGeoLocation
 *      IDENTIFIED BY tcg-tr-ID-entGeoLocation }
 *
 * A Trait that specifies a geographic location of an entity using the EntityGeoLocationTrait SHALL use tcg-tr-cat-entGeoLocation in its traitCategory field.
 * }</pre>
 */
@EqualsAndHashCode(callSuper = true)
@Getter
@Jacksonized
@JsonFormat(with = JsonFormat.Feature.ACCEPT_CASE_INSENSITIVE_PROPERTIES)
@JsonIgnoreProperties(ignoreUnknown = true)
@SuperBuilder(toBuilder = true)
@ToString
public class EntityGeoLocationTrait extends Trait<EntityGeoLocation, EntityGeoLocationTrait> {
    /**
     * Creates a new EntityGeoLocationTrait with no fields set. Use {@code builder()} to make one with values.
     */
    public EntityGeoLocationTrait() {
    }

    /**
     * Attempts to convert the provided object into an instance of this trait.
     * @param obj the object to convert
     * @return EntityGeoLocationTrait
     */
    public static EntityGeoLocationTrait getInstance(Object obj) {
        return Trait.getInstance(obj, EntityGeoLocationTrait.class, EntityGeoLocationTrait::fromASN1Sequence, EntityGeoLocationTrait::fromJsonNode);
    }

    /**
     * Attempts to read the provided sequence into an instance of this trait.
     * @param seq ASN1Sequence to parse
     * @return EntityGeoLocationTrait
     */
    public static EntityGeoLocationTrait fromASN1Sequence(ASN1Sequence seq) {
        return EntityGeoLocationTrait.builder()
                .traitType(EntityGeoLocationTrait.class)
                .fromASN1Sequence(seq, EntityGeoLocation::getInstance)
                .build();
    }

    /**
     * Attempts to read the provided JSON node into an instance of this trait.
     * @param node JSON node to parse
     * @return EntityGeoLocationTrait
     */
    public static EntityGeoLocationTrait fromJsonNode(JsonNode node) {
        return EntityGeoLocationTrait.builder()
                .traitType(EntityGeoLocationTrait.class)
                .deserializeTraitDescriptors(node)
                .traitValue(node, EntityGeoLocation.class)
                .build();
    }

    /**
     * Initializes a builder with expected EntityGeoLocationTrait metadata.
     * @return EntityGeoLocationTrait Builder
     */
    public static EntityGeoLocationTraitBuilder<?, ?> builder() {
        return new EntityGeoLocationTraitBuilderImpl()
                .traitType(EntityGeoLocationTrait.class)
                .traitId(TCGObjectIdentifier.tcgTrIdEntGeoLocation)
                .traitCategory(TCGObjectIdentifier.tcgTrCatEntGeoLocation);
    }

    /**
     * Needed to include this to satisfy Javadoc compiling.
     * A future version of SuperBuilder could fix it.
     * @param <C> Trait type
     * @param <B> Builder type
     */
    public static abstract class EntityGeoLocationTraitBuilder<C extends EntityGeoLocationTrait, B extends EntityGeoLocationTrait.EntityGeoLocationTraitBuilder<C, B>> extends TraitBuilder<EntityGeoLocation, EntityGeoLocationTrait, C, B> {

        /**
         * Creates the builder.
         */
        protected EntityGeoLocationTraitBuilder() {
        }
    }
}
