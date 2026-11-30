package paccor.tcg.credential;

import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * Records a name for each OID as it is declared, so the name sits next to the OID.
 * Used while {@link TCGObjectIdentifier} initializes. The result is read through {@link OidNames}.
 * A second name for one OID, or one name (ignoring case) for two OIDs, is a programming error and fails class
 * initialization.
 */
final class OidNameRegistrar {
    private final Map<ASN1ObjectIdentifier, String> names = new LinkedHashMap<>();
    private final Map<String, ASN1ObjectIdentifier> oids = new HashMap<>();

    /**
     * @param name readable name
     * @param oid dotted OID
     * @return the interned OID
     */
    ASN1ObjectIdentifier root(String name, String oid) {
        return register(name, new ASN1ObjectIdentifier(oid));
    }

    /**
     * @param parent parent OID
     * @param name readable name
     * @param arc the branch below the parent
     * @return the interned OID
     */
    ASN1ObjectIdentifier branch(ASN1ObjectIdentifier parent, String name, String arc) {
        return register(name, parent.branch(arc));
    }

    /**
     * Name an OID declared outside paccor.
     * @param name readable name
     * @param oid the OID
     * @return the interned OID
     */
    ASN1ObjectIdentifier register(String name, ASN1ObjectIdentifier oid) {
        ASN1ObjectIdentifier interned = oid.intern();
        String key = name.toLowerCase(Locale.ROOT);
        Optional.ofNullable(names.get(interned))
                .filter(previous -> !previous.equals(name))
                .ifPresent(previous -> {
                    throw new IllegalStateException("OID " + interned.getId() + " is named both " + previous + " and " + name);
                });
        Optional.ofNullable(oids.get(key))
                .filter(previous -> !previous.equals(interned))
                .ifPresent(previous -> {
                    throw new IllegalStateException("Name " + name + " is used for both " + previous.getId()
                            + " and " + interned.getId());
                });
        names.putIfAbsent(interned, name);
        oids.putIfAbsent(key, interned);
        return interned;
    }

    /**
     * @return every registered name by OID, in registration order
     */
    Map<ASN1ObjectIdentifier, String> names() {
        return Collections.unmodifiableMap(new LinkedHashMap<>(names));
    }
}
