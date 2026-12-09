package paccor.tcg.credential;

import lombok.EqualsAndHashCode;
import lombok.experimental.SuperBuilder;
import org.bouncycastle.asn1.ASN1Sequence;
import tools.jackson.databind.JsonNode;

/**
 * <pre>{@code
 * StatusTrait TRAIT ::= {
 *      SYNTAX AttributeStatus
 *      IDENTIFIED BY tcg-tr-ID-status }
 * }</pre>
 */
@EqualsAndHashCode(callSuper = true)
@SuperBuilder(toBuilder = true)
public class StatusTrait extends Trait<AttributeStatus, StatusTrait> {
    /**
     * Creates a new StatusTrait with no fields set. Use {@code builder()} to make one with values.
     */
    public StatusTrait() {
    }

    /**
     * Attempts to convert the provided object into an instance of this trait.
     * @param obj the object to convert
     * @return StatusTrait
     */
    public static StatusTrait getInstance(Object obj) {
        return Trait.getInstance(obj, StatusTrait.class, StatusTrait::fromASN1Sequence, StatusTrait::fromJsonNode);
    }

    /**
     * Attempts to read the provided sequence into an instance of this trait.
     * @param seq ASN1Sequence to parse
     * @return StatusTrait
     */
    public static StatusTrait fromASN1Sequence(ASN1Sequence seq) {
        return StatusTrait.builder()
                .traitType(StatusTrait.class)
                .fromASN1Sequence(seq, AttributeStatus::getInstance).build();
    }

    /**
     * Attempts to read the provided JSON node into an instance of this trait.
     * @param node JSON node to parse
     * @return StatusTrait
     */
    public static StatusTrait fromJsonNode(JsonNode node) {
        return StatusTrait.builder()
                .traitType(StatusTrait.class)
                .deserializeTraitDescriptors(node)
                .traitValue(node, AttributeStatus.class)
                .build();
    }

    /**
     * Initializes a builder with expected StatusTrait metadata.
     * @return StatusTrait Builder
     */
    public static StatusTraitBuilder<?, ?> builder() {
        return new StatusTraitBuilderImpl()
                .traitType(StatusTrait.class)
                .traitId(TCGObjectIdentifier.tcgTrIdStatus)
                .traitCategory(TCGObjectIdentifier.tcgTrCatComponentStatus)
                .traitRegistry(TCGObjectIdentifier.tcgTrRegNone);
    }

    /**
     * Needed to include this to satisfy Javadoc compiling.
     * A future version of SuperBuilder could fix it.
     * @param <C> Trait type
     * @param <B> Builder type
     */
    public static abstract class StatusTraitBuilder<C extends StatusTrait, B extends StatusTrait.StatusTraitBuilder<C, B>> extends TraitBuilder<AttributeStatus, StatusTrait, C, B> {

        /**
         * Creates the builder.
         */
        protected StatusTraitBuilder() {
        }
    }
}
