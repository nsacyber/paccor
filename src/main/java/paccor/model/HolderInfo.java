package paccor.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import lombok.Builder;
import org.bouncycastle.asn1.x509.Holder;
import org.bouncycastle.util.encoders.Base64;

/**
 * The holder of a platform certificate: the certificate it is bound to, identified by issuer and serial number
 * (baseCertificateID). That is the TPM's EK certificate, or for a delta platform certificate, the base platform
 * certificate.
 * @param holder the decoded Holder
 * @param holderDerB64 the Holder, Base64-encoded DER
 */
@Builder
public record HolderInfo(@JsonIgnore Holder holder, String holderDerB64) {
    /**
     * Decodes a holder from Base64-encoded DER.
     * @param b64 the encoding, possibly null
     * @return the holder; null for null input
     */
    public static final HolderInfo fromDerB64(String b64) {
        if (b64 == null) return null;
        try {
            return HolderInfo.builder()
                    .holder(Holder.getInstance(Base64.decode(b64)))
                    .holderDerB64(b64)
                    .build();
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Wraps a decoded holder, keeping its encoding.
     * @param holderAsn1 the Holder, possibly null
     * @return the holder; null for null input
     */
    public static final HolderInfo fromHolder(Holder holderAsn1) {
        if (holderAsn1 == null) {
            return null;
        }
        String holderDerB64 = null;
        try {
            holderDerB64 = Base64.toBase64String(holderAsn1.getEncoded("DER"));
        } catch (Exception ignored) {}

        return HolderInfo.builder()
                .holder(holderAsn1)
                .holderDerB64(holderDerB64)
                .build();
    }

    /**
     * The decoded Holder, decoding it from the encoding if needed.
     * @return the Holder, or null if there is none or it cannot be decoded
     */
    public Holder resolvedHolder() {
        if (holder != null) {
            return holder;
        }
        if (holderDerB64 == null || holderDerB64.isBlank()) {
            return null;
        }
        try {
            return Holder.getInstance(Base64.decode(holderDerB64));
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Describes the holder for display.
     * @return the issuer and serial number of the base certificate, or whether a holder is present
     */
    public String describe() {
        Holder resolved = resolvedHolder();
        if (resolved != null) {
            return "Issuer: " + resolved.getBaseCertificateID().getIssuer().toString() + ", Serial: " + resolved.getBaseCertificateID().getSerial().toString();
        }
        return holderDerB64 != null && !holderDerB64.isBlank() ? "present" : "unknown";
    }
}
