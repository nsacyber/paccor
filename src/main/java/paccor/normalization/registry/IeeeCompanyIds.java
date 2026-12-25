package paccor.normalization.registry;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import paccor.normalization.HexNormalizer;

/**
 * The IEEE Registration Authority's 24-bit company IDs: MAC Address Block Large (MA-L) assignments, the
 * Organizationally Unique Identifiers, and Company ID (CID) assignments.
 */
public final class IeeeCompanyIds {

    private static final int COMPANY_ID_BYTES = 3;

    private static final int COMPANY_ID_DIGITS = 6;

    private static final int ASSIGNMENT_COLUMN = 1;

    private static final int ORGANIZATION_COLUMN = 2;

    private final Map<String, String> organizationById;

    private final IeeeCompanyIds fallback;

    private IeeeCompanyIds(Map<String, String> organizationById, IeeeCompanyIds fallback) {
        this.organizationById = organizationById;
        this.fallback = fallback;
    }

    /**
     * No entries.
     * @return an empty list
     */
    public static IeeeCompanyIds empty() {
        return new IeeeCompanyIds(Map.of(), null);
    }

    /**
     * Reads a copy of the csv. Skips the header row, and rows whose assignment is not six hex digits.
     * @param in the content, read as UTF-8
     * @return the entries
     * @throws IOException if the content cannot be read
     */
    public static IeeeCompanyIds parse(InputStream in) throws IOException {
        Map<String, String> organizations = new HashMap<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                List<String> columns = columns(line);
                if (columns.size() > ORGANIZATION_COLUMN) {
                    String assignment = columns.get(ASSIGNMENT_COLUMN).trim();
                    String organization = columns.get(ORGANIZATION_COLUMN).trim();
                    if (HexNormalizer.isHexDigits(assignment, COMPANY_ID_DIGITS) && !organization.isEmpty()) {
                        organizations.putIfAbsent(assignment.toLowerCase(Locale.ROOT), organization);
                    }
                }
            }
        }
        return new IeeeCompanyIds(Map.copyOf(organizations), null);
    }

    /**
     * Additional registry for IDs this one might not have.
     * @param fallback the other list
     * @return the combined list
     */
    public IeeeCompanyIds withFallback(IeeeCompanyIds fallback) {
        return new IeeeCompanyIds(organizationById, fallback);
    }

    /**
     * The organization a company ID is assigned to.
     * @param companyId the OUI or CID as six hex digits, in any of the forms {@link HexNormalizer} reads, such as
     *                  {@code 00-1B-21} or {@code 001b21}
     * @return the organization, if the ID is publicly assigned
     */
    public Optional<String> organization(String companyId) {
        String key = HexNormalizer.normalize(companyId, COMPANY_ID_BYTES);
        return Optional.ofNullable(organizationById.get(key))
                .or(() -> Optional.ofNullable(fallback).flatMap(next -> next.organization(companyId)));
    }

    /**
     * Splits a CSV row: commas separate columns, and a quoted column may hold commas and doubled quotes.
     */
    private static List<String> columns(String line) {
        List<String> columns = new ArrayList<>();
        StringBuilder column = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (quoted && c == '"' && i + 1 < line.length() && line.charAt(i + 1) == '"') {
                column.append('"');
                i++;
            } else if (c == '"') {
                quoted = !quoted;
            } else if (c == ',' && !quoted) {
                columns.add(column.toString());
                column.setLength(0);
            } else {
                column.append(c);
            }
        }
        columns.add(column.toString());
        return columns;
    }
}
