package paccor.model;

import lombok.Builder;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.util.encoders.Base64;

/**
 * A distinguished name, decoded or as Base64-encoded DER.
 * @param name the decoded name, if it was decoded
 * @param nameDerB64 the name, Base64-encoded DER
 */
@Builder
public record NameInfo(X500Name name, String nameDerB64) {
    /**
     * Decodes a name from Base64-encoded DER.
     * @param b64 the encoding, possibly null
     * @return the name; null for null input
     */
    public static NameInfo fromDerB64(String b64) {
        if (b64 == null) return null;
        try {
            return NameInfo.builder()
                    .name(X500Name.getInstance(Base64.decode(b64)))
                    .nameDerB64(b64)
                    .build();
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * The decoded name, decoding it from the encoding if needed.
     * @return the name, or null if there is none or it cannot be decoded
     */
    public X500Name resolvedName() {
        if (name != null) {
            return name;
        }
        if (nameDerB64 == null || nameDerB64.isBlank()) {
            return null;
        }
        try {
            return X500Name.getInstance(Base64.decode(nameDerB64));
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Describes the name for display.
     * @return the name, or whether one is present
     */
    public String describe() {
        X500Name resolved = resolvedName();
        if (resolved != null) {
            return resolved.toString();
        }
        return nameDerB64 != null && !nameDerB64.isBlank() ? "present" : "unknown";
    }
}
