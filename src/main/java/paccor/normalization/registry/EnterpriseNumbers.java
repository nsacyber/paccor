package paccor.normalization.registry;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * IANA's Private Enterprise Numbers.
 * <a href="https://www.iana.org/assignments/enterprise-numbers.txt">enterprise-numbers.txt</a>.
 * The prefix of the numbers is {@code iso.org.dod.internet.private.enterprise (1.3.6.1.4.1)}.
 */
public final class EnterpriseNumbers {

    /**
     * The OID of the private enterprise numbers.
     * <pre>
     * enterprise OBJECT IDENTIFIER ::= {iso(1) identified-organization(3) dod(6) internet(1) private(4) enterprise(1)}
     * </pre>
     */
    public static final ASN1ObjectIdentifier ENTERPRISE = new ASN1ObjectIdentifier("1.3.6.1.4.1");

    private static final Pattern NUMBER_LINE = Pattern.compile("^\\d+$");

    private static final String ORGANIZATION_INDENT = "  ";

    private final Map<Long, String> organizationByNumber;

    private final EnterpriseNumbers fallback;

    private EnterpriseNumbers(Map<Long, String> organizationByNumber, EnterpriseNumbers fallback) {
        this.organizationByNumber = organizationByNumber;
        this.fallback = fallback;
    }

    /**
     * No entries.
     * @return an empty list
     */
    public static EnterpriseNumbers empty() {
        return new EnterpriseNumbers(Map.of(), null);
    }

    /**
     * Reads a copy of enterprise-numbers.txt.
     * @param in the content, read as UTF-8
     * @return the entries
     * @throws IOException if the content cannot be read
     */
    public static EnterpriseNumbers parse(InputStream in) throws IOException {
        Map<Long, String> organizations = new HashMap<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            Long number = null;
            String line;
            while ((line = reader.readLine()) != null) {
                if (NUMBER_LINE.matcher(line).matches()) {
                    number = Long.parseLong(line);
                } else if (number != null && line.startsWith(ORGANIZATION_INDENT)
                        && !line.startsWith(ORGANIZATION_INDENT + " ")) {
                    String organization = line.trim();
                    if (!organization.isEmpty()) {
                        organizations.putIfAbsent(number, organization);
                    }
                    number = null;
                }
            }
        }
        return new EnterpriseNumbers(Map.copyOf(organizations), null);
    }

    /**
     * Additional registry for entries this one might not have.
     * @param fallback the other list
     * @return the combined list
     */
    public EnterpriseNumbers withFallback(EnterpriseNumbers fallback) {
        return new EnterpriseNumbers(organizationByNumber, fallback);
    }

    /**
     * The organization a private enterprise number is assigned to.
     * @param number the number
     * @return the organization, if the number is assigned
     */
    public Optional<String> organization(long number) {
        return Optional.ofNullable(organizationByNumber.get(number))
                .or(() -> Optional.ofNullable(fallback).flatMap(next -> next.organization(number)));
    }

    /**
     * The organization of a private enterprise number OID, or of an OID under one.
     * @param oid an OID under {@code 1.3.6.1.4.1}, such as {@code 1.3.6.1.4.1.343}
     * @return the organization, if the OID is under an assigned number
     */
    public Optional<String> organization(ASN1ObjectIdentifier oid) {
        return number(oid).flatMap(this::organization);
    }

    /**
     * The private enterprise number of an OID.
     * @param oid an OID under {@code 1.3.6.1.4.1}
     * @return the number, the arc after {@code 1.3.6.1.4.1}; empty if the OID is not under it
     */
    public static Optional<Long> number(ASN1ObjectIdentifier oid) {
        return Optional.ofNullable(oid)
                .filter(id -> id.on(ENTERPRISE))
                .map(id -> id.getId().substring(ENTERPRISE.getId().length() + 1).split("\\.")[0])
                .map(Long::parseLong);
    }
}
