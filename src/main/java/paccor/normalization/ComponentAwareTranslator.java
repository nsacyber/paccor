package paccor.normalization;

import paccor.tcg.credential.TraitMap;

/**
 * Supports translation of a trait that depends on the component it is part of. For example, the Storage Component
 * Class Registry translation depends on the interface the componentClassValue names.
 */
public interface ComponentAwareTranslator extends TraitValueTranslator {
    /**
     * The translator to apply to one component's traits.
     * @param component the component's traits
     * @return a translator for the component's traits
     */
    TraitValueTranslator forComponent(TraitMap component);
}
