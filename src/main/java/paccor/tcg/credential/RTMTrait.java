package paccor.tcg.credential;

import lombok.EqualsAndHashCode;
import lombok.experimental.SuperBuilder;
import org.bouncycastle.asn1.ASN1Sequence;
import tools.jackson.databind.JsonNode;

/**
 * <pre>{@code
 * RTMTrait TRAIT ::= {
 *      SYNTAX RTMTypes
 *      IDENTIFIED BY tcg-tr-ID-RTM }
 *
 * A Trait that identifies the Root of Trust for Measurement using the RTMTrait SHALL use tcg-tr-cat-RTM in its traitCategory field.
 * }</pre>
 */
@EqualsAndHashCode(callSuper = true)
@SuperBuilder(toBuilder = true)
public class RTMTrait extends Trait<RTMTypes, RTMTrait> {
    /**
     * Creates a new RTMTrait with no fields set. Use {@code builder()} to make one with values.
     */
    public RTMTrait() {
    }

    /**
     * Attempts to convert the provided object into an instance of this trait.
     * @param obj the object to convert
     * @return RTMTrait
     */
    public static RTMTrait getInstance(Object obj) {
        return Trait.getInstance(obj, RTMTrait.class, RTMTrait::fromASN1Sequence, RTMTrait::fromJsonNode);
    }

    /**
     * Attempts to read the provided sequence into an instance of this trait.
     * @param seq ASN1Sequence to parse
     * @return RTMTrait
     */
    public static RTMTrait fromASN1Sequence(ASN1Sequence seq) {
        return RTMTrait.builder()
                .traitType(RTMTrait.class)
                .fromASN1Sequence(seq, RTMTypes::getInstance).build();
    }

    /**
     * Attempts to read the provided JSON node into an instance of this trait.
     * @param node JSON node to parse
     * @return RTMTrait
     */
    public static RTMTrait fromJsonNode(JsonNode node) {
        return RTMTrait.builder()
                .traitType(RTMTrait.class)
                .deserializeTraitDescriptors(node)
                .traitValue(node, RTMTypes.class)
                .build();
    }

    /**
     * Initializes a builder with expected RTMTrait metadata.
     * @return RTMTrait Builder
     */
    public static RTMTraitBuilder<?, ?> builder() {
        return new RTMTraitBuilderImpl()
                .traitType(RTMTrait.class)
                .traitId(TCGObjectIdentifier.tcgTrIdRtm)
                .traitCategory(TCGObjectIdentifier.tcgTrCatRtm)
                .traitRegistry(TCGObjectIdentifier.tcgTrRegNone);
    }

    /**
     * Needed to include this to satisfy Javadoc compiling.
     * A future version of SuperBuilder could fix it.
     * @param <C> Trait type
     * @param <B> Builder type
     */
    public static abstract class RTMTraitBuilder<C extends RTMTrait, B extends RTMTrait.RTMTraitBuilder<C, B>> extends TraitBuilder<RTMTypes, RTMTrait, C, B> {

        /**
         * Creates the builder.
         */
        protected RTMTraitBuilder() {
        }
    }
}
