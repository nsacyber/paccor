package paccor.tcg.credential;

import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.style.BCStyle;

/**
 * Readable names for object identifiers. Names are next to OIDs in {@link TCGObjectIdentifier}.
 * (TCG OIDs, and the standard extensions paccor interprets), and from BouncyCastle's X.500 attribute names
 * ({@link BCStyle}). Unnamed OIDs are described by their dotted form.
 */
public final class OidNames {
    private static final Map<String, ASN1ObjectIdentifier> OIDS_BY_NAME =
            TCGObjectIdentifier.NAMES_BY_OID.entrySet().stream()
                    .collect(
                            Collectors.toUnmodifiableMap(entry ->
                                                            entry.getValue().toLowerCase(Locale.ROOT),
                                                            Map.Entry::getKey)
                    );

    private OidNames() {}

    /**
     * The readable name of an OID: paccor's name for a TCG OID, else BouncyCastle's for a directory attribute.
     * @param oid ASN1ObjectIdentifier object identifier
     * @return the readable name, if one is known
     */
    public static Optional<String> name(ASN1ObjectIdentifier oid) {
        return Optional.ofNullable(oid)
                .flatMap(value -> Optional.ofNullable(TCGObjectIdentifier.NAMES_BY_OID.get(value))
                        .or(() -> Optional.ofNullable(BCStyle.INSTANCE.oidToDisplayName(value))));
    }

    /**
     * An OID with its readable name, for messages.
     * @param oid ASN1ObjectIdentifier object identifier
     * @return String of the format "name (dotted.oid)" when a name is known.
     * Otherwise, the dotted OID, or "?" for null.
     */
    public static String describe(ASN1ObjectIdentifier oid) {
        return Optional.ofNullable(oid)
                .map(value -> name(value).map(name -> name + " (" + value.getId() + ")").orElse(value.getId()))
                .orElse("?");
    }

    /**
     * Resolve a registered name (case-insensitive, for example {@code tcgTrCatComponentRevision}) or a dotted OID.
     * @param nameOrOid registered name or dotted OID
     * @return the object identifier, or empty if the input is neither a known name nor a valid OID
     */
    public static Optional<ASN1ObjectIdentifier> fromName(String nameOrOid) {
        return Optional.ofNullable(nameOrOid)
                .map(String::trim)
                .filter(value -> !value.isEmpty())
                .flatMap(value -> Optional.ofNullable(OIDS_BY_NAME.get(value.toLowerCase(Locale.ROOT)))
                        .or(() -> Optional.ofNullable(ASN1ObjectIdentifier.tryFromID(value))));
    }
}
