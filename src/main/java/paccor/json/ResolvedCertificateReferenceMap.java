package paccor.json;

import com.fasterxml.jackson.annotation.JsonIgnore;
import java.util.List;
import java.util.Map;
import paccor.model.CertificateReference;
import paccor.tcg.credential.Trait;
import paccor.tcg.credential.TraitMap;

/**
 * Trait map that also carries file-backed certificate reference metadata
 * used to build those traits.
 */
public class ResolvedCertificateReferenceMap extends TraitMap {
    @JsonIgnore
    private final List<CertificateReference> certificateReferences;

    /**
     * Creates the map.
     * @param traits the traits, by class
     * @param certificateReferences the certificates the traits were read from, possibly null
     */
    public ResolvedCertificateReferenceMap(
            Map<Class<? extends Trait<?, ?>>, List<Trait<?, ?>>> traits,
            List<CertificateReference> certificateReferences) {
        super(traits);
        this.certificateReferences = List.copyOf(certificateReferences != null ? certificateReferences : List.of());
    }

    /**
     * The certificates the traits were read from.
     * @return the references; empty if none were read from files
     */
    @JsonIgnore
    public List<CertificateReference> certificateReferences() {
        return certificateReferences;
    }

    /**
     * The certificates a trait map was read from.
     * @param traits a trait map
     * @return the references, or empty if the map was not read from certificate files
     */
    public static List<CertificateReference> referencesOf(TraitMap traits) {
        if (traits instanceof ResolvedCertificateReferenceMap resolved) {
            return resolved.certificateReferences();
        }
        return List.of();
    }
}
