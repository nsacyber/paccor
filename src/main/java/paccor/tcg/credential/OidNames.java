package paccor.tcg.credential;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.Extension;

/**
 * Readable names for the TCG object identifiers paccor works with: the constants in {@link TCGObjectIdentifier},
 * X.509 extensions ({@link Extension}), and X.500 attribute types ({@link BCStyle}).
 * When an OID has more than one name, the TCG name wins, then the extension name, then the X.500 name.
 */
public final class OidNames {
    private static final Map<ASN1ObjectIdentifier, String> NAMES_BY_OID;
    private static final Map<String, ASN1ObjectIdentifier> TCG_OIDS_BY_NAME;

    static {
        Map<ASN1ObjectIdentifier, String> names = new LinkedHashMap<>();
        Map<String, ASN1ObjectIdentifier> tcgByName = new LinkedHashMap<>();
        constants(TCGObjectIdentifier.class).forEach(entry -> {
            names.putIfAbsent(entry.getValue(), entry.getKey());
            tcgByName.putIfAbsent(entry.getKey().toLowerCase(Locale.ROOT), entry.getValue());
        });
        Stream.concat(constants(Extension.class), constants(BCStyle.class))
                .forEach(entry -> names.putIfAbsent(entry.getValue(), entry.getKey()));
        NAMES_BY_OID = Collections.unmodifiableMap(names);
        TCG_OIDS_BY_NAME = Collections.unmodifiableMap(tcgByName);
    }

    private OidNames() {}

    /**
     * @param oid ASN1ObjectIdentifier object identifier
     * @return the readable name, if one is known
     */
    public static Optional<String> name(ASN1ObjectIdentifier oid) {
        return Optional.ofNullable(oid).map(NAMES_BY_OID::get);
    }

    /**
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
     * Resolve a TCG constant name (case-insensitive, for example {@code tcgTrCatComponentRevision}) or a dotted OID.
     * @param nameOrOid constant name or dotted OID
     * @return the object identifier, or empty if the input is neither a known name nor a valid OID
     */
    public static Optional<ASN1ObjectIdentifier> fromName(String nameOrOid) {
        return Optional.ofNullable(nameOrOid)
                .map(String::trim)
                .filter(value -> !value.isEmpty())
                .flatMap(value -> Optional.ofNullable(TCG_OIDS_BY_NAME.get(value.toLowerCase(Locale.ROOT)))
                        .or(() -> parseOid(value)));
    }

    private static Optional<ASN1ObjectIdentifier> parseOid(String value) {
        return Optional.ofNullable(ASN1ObjectIdentifier.tryFromID(value));
    }

    private static Stream<Map.Entry<String, ASN1ObjectIdentifier>> constants(Class<?> holder) {
        return Arrays.stream(holder.getFields())
                .filter(field -> Modifier.isStatic(field.getModifiers()))
                .filter(field -> ASN1ObjectIdentifier.class.equals(field.getType()))
                .flatMap(field -> read(field).map(oid -> Map.entry(field.getName(), oid)).stream());
    }

    private static Optional<ASN1ObjectIdentifier> read(Field field) {
        try {
            return Optional.ofNullable((ASN1ObjectIdentifier) field.get(null));
        } catch (IllegalAccessException e) {
            return Optional.empty();
        }
    }
}
