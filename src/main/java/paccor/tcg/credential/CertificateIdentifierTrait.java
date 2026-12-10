package paccor.tcg.credential;

import lombok.EqualsAndHashCode;
import lombok.experimental.SuperBuilder;
import org.bouncycastle.asn1.ASN1Sequence;
import tools.jackson.databind.JsonNode;

/**
 * <pre>{@code
 * CertificateIdentifierTrait TRAIT ::= {
 *      SYNTAX CertificateIdentifier
 *      IDENTIFIED BY tcg-tr-ID-certificateIdentifier }
 * }</pre>
 */
@EqualsAndHashCode(callSuper = true)
@SuperBuilder(toBuilder = true)
public class CertificateIdentifierTrait extends Trait<CertificateIdentifier, CertificateIdentifierTrait> {
    /**
     * Creates a new CertificateIdentifierTrait with no fields set. Use {@code builder()} to make one with values.
     */
    public CertificateIdentifierTrait() {
    }

    /**
     * Attempts to convert the provided object into an instance of this trait.
     * @param obj the object to convert
     * @return CertificateIdentifierTrait
     */
    public static CertificateIdentifierTrait getInstance(Object obj) {
        return Trait.getInstance(obj, CertificateIdentifierTrait.class, CertificateIdentifierTrait::fromASN1Sequence, CertificateIdentifierTrait::fromJsonNode);
    }

    /**
     * Attempts to read the provided sequence into an instance of this trait.
     * @param seq ASN1Sequence to parse
     * @return CertificateIdentifierTrait
     */
    public static CertificateIdentifierTrait fromASN1Sequence(ASN1Sequence seq) {
        return CertificateIdentifierTrait.builder()
                .traitType(CertificateIdentifierTrait.class)
                .fromASN1Sequence(seq, CertificateIdentifier::getInstance)
                .build();
    }

    /**
     * Attempts to read the provided JSON node into an instance of this trait.
     * @param node JSON node to parse
     * @return CertificateIdentifierTrait
     */
    public static CertificateIdentifierTrait fromJsonNode(JsonNode node) {
        return CertificateIdentifierTrait.builder()
                .traitType(CertificateIdentifierTrait.class)
                .deserializeTraitDescriptors(node)
                .traitValue(node, CertificateIdentifier.class)
                .build();
    }

    /**
     * Initializes a builder with expected CertificateIdentifierTrait metadata.
     * @return CertificateIdentifierTrait Builder
     */
    public static CertificateIdentifierTraitBuilder<?, ?> builder() {
        return new CertificateIdentifierTraitBuilderImpl()
                .traitType(CertificateIdentifierTrait.class)
                .traitId(TCGObjectIdentifier.tcgTrIdCertificateIdentifier)
                .traitRegistry(TCGObjectIdentifier.tcgTrRegNone);
    }

    /**
     * Needed to include this to satisfy Javadoc compiling.
     * A future version of SuperBuilder could fix it.
     * @param <C> Trait type
     * @param <B> Builder type
     */
    public static abstract class CertificateIdentifierTraitBuilder<C extends CertificateIdentifierTrait, B extends CertificateIdentifierTraitBuilder<C, B>> extends TraitBuilder<CertificateIdentifier, CertificateIdentifierTrait, C, B> {

        /**
         * Creates the builder.
         */
        protected CertificateIdentifierTraitBuilder() {
        }
    }
}
