package paccor.tcg.credential;

import lombok.EqualsAndHashCode;
import lombok.experimental.SuperBuilder;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import tools.jackson.databind.JsonNode;

/**
 * <pre>{@code
 * PublicKeyTrait TRAIT ::= {
 *      SYNTAX SubjectPublicKeyInfo
 *      IDENTIFIED BY tcg-tr-ID-PublicKey }
 *
 * A Trait that contains a Public Key using the PublicKeyTrait SHALL use tcg-tr-cat-PublicKey in its traitCategory field.
 * }</pre>
 */
@EqualsAndHashCode(callSuper = true)
@SuperBuilder(toBuilder = true)
public class PublicKeyTrait extends Trait<SubjectPublicKeyInfo, PublicKeyTrait> {
    /**
     * Creates a new PublicKeyTrait with no fields set. Use {@code builder()} to make one with values.
     */
    public PublicKeyTrait() {
    }

    /**
     * Attempts to convert the provided object into an instance of this trait.
     * @param obj the object to convert
     * @return PublicKeyTrait
     */
    public static PublicKeyTrait getInstance(Object obj) {
        return Trait.getInstance(obj, PublicKeyTrait.class, PublicKeyTrait::fromASN1Sequence, PublicKeyTrait::fromJsonNode);
    }

    /**
     * Attempts to read the provided sequence into an instance of this trait.
     * @param seq ASN1Sequence to parse
     * @return PublicKeyTrait
     */
    public static PublicKeyTrait fromASN1Sequence(ASN1Sequence seq) {
        return PublicKeyTrait.builder()
                .traitType(PublicKeyTrait.class)
                .fromASN1Sequence(seq, SubjectPublicKeyInfo::getInstance)
                .build();
    }

    /**
     * Attempts to read the provided JSON node into an instance of this trait.
     * @param node JSON node to parse
     * @return PublicKeyTrait
     */
    public static PublicKeyTrait fromJsonNode(JsonNode node) {
        return PublicKeyTrait.builder()
                .traitType(PublicKeyTrait.class)
                .deserializeTraitDescriptors(node)
                .traitValue(node, SubjectPublicKeyInfo.class)
                .build();
    }

    /**
     * Initializes a builder with expected PublicKeyTrait metadata.
     * @return PublicKeyTrait Builder
     */
    public static PublicKeyTraitBuilder<?, ?> builder() {
        return new PublicKeyTraitBuilderImpl()
                .traitType(PublicKeyTrait.class)
                .traitId(TCGObjectIdentifier.tcgTrIdPublicKey)
                .traitCategory(TCGObjectIdentifier.tcgTrCatPublicKey);
    }

    /**
     * Needed to include this to satisfy Javadoc compiling.
     * A future version of SuperBuilder could fix it.
     * @param <C> Trait type
     * @param <B> Builder type
     */
    public static abstract class PublicKeyTraitBuilder<C extends PublicKeyTrait, B extends PublicKeyTrait.PublicKeyTraitBuilder<C, B>> extends TraitBuilder<SubjectPublicKeyInfo, PublicKeyTrait, C, B> {

        /**
         * Creates the builder.
         */
        protected PublicKeyTraitBuilder() {
        }
    }
}
