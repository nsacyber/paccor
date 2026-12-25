package paccor.normalization.registry;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import paccor.exception.JsonException;
import paccor.json.ComponentClassJsonHelper;
import paccor.json.schema.ComponentClassSchema;

/**
 * The tables of component-class.json, read by {@link ComponentClassJsonHelper}: the class value names of the TCG,
 * SMBIOS and Storage component class registries, and the values of SMBIOS structure fields those registries reference.
 * <pre>
 * "TCG": { "Microprocessor": { "ID": "0x00010000", "Types": { "0x00000002": "CPU", ... } }, ... }
 * </pre>
 * <pre>
 * "SMBIOS Fields": { "Processor Family": { "0x00C6": "Intel® Core™ i7 processor", ... }, ... }
 * </pre>
 */
public final class ComponentClassTables {

    /**
     * The section of the TCG Component Class Registry class values.
     */
    public static final String TCG = ComponentClassSchema.TCG;

    /**
     * The section of the SMBIOS Component Class Registry class values.
     */
    public static final String SMBIOS = ComponentClassSchema.SMBIOS;

    /**
     * The section of the Storage Component Class Registry class values: the ATA form factors and SCSI peripheral
     * device types.
     */
    public static final String STORAGE = ComponentClassSchema.STORAGE;

    /**
     * The section of the SMBIOS structure field values, from DSP0134.
     */
    public static final String SMBIOS_FIELDS = ComponentClassSchema.SMBIOS_FIELDS;

    private static final String BIT = "Bit ";

    private final Map<String, Map<Integer, Category>> categories;

    private final Map<String, Map<Integer, String>> fields;

    private final ComponentClassTables fallback;

    private ComponentClassTables(Map<String, Map<Integer, Category>> categories,
                                 Map<String, Map<Integer, String>> fields, ComponentClassTables fallback) {
        this.categories = categories;
        this.fields = fields;
        this.fallback = fallback;
    }

    /**
     * No tables.
     * @return empty tables
     */
    public static ComponentClassTables empty() {
        return new ComponentClassTables(Map.of(), Map.of(), null);
    }

    /**
     * Reads a copy of component-class.json.
     * @param in the content
     * @return the tables
     * @throws IOException if the content cannot be read or is not component-class.json
     */
    public static ComponentClassTables parse(InputStream in) throws IOException {
        ComponentClassJsonHelper json;
        try {
            json = ComponentClassJsonHelper.read(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        } catch (JsonException e) {
            throw new IOException(e.getMessage(), e);
        }
        Map<String, Map<Integer, Category>> categories = Map.of(
                TCG, categories(json.tcg()),
                SMBIOS, categories(json.smbios()),
                STORAGE, categories(json.storage()));
        Map<String, Map<Integer, String>> fields = new HashMap<>();
        Optional.ofNullable(json.smbiosFields()).orElse(Map.of())
                .forEach((field, table) -> fields.put(field, codes(table)));
        return new ComponentClassTables(categories, Map.copyOf(fields), null);
    }

    /**
     * Additional registry for entries the first might not have.
     * @param fallback the other tables
     * @return the combined tables
     */
    public ComponentClassTables withFallback(ComponentClassTables fallback) {
        return new ComponentClassTables(categories, fields, fallback);
    }

    /**
     * The name of a category.
     * @param section the registry section, such as {@value #TCG}
     * @param categoryId the category ID, the class value bits it sets, such as {@code 0x00010000}
     * @return the name, if the category is known
     */
    public Optional<String> categoryName(String section, int categoryId) {
        return Optional.ofNullable(categories.getOrDefault(section, Map.of()).get(categoryId))
                .map(Category::name)
                .or(() -> Optional.ofNullable(fallback).flatMap(next -> next.categoryName(section, categoryId)));
    }

    /**
     * The name of a type within a category.
     * @param section the registry section, such as {@value #TCG}
     * @param categoryId the category ID, such as {@code 0x00010000}
     * @param typeId the type ID, the class value bits outside the category ID
     * @return the name, if the category and type are known
     */
    public Optional<String> typeName(String section, int categoryId, int typeId) {
        return Optional.ofNullable(categories.getOrDefault(section, Map.of()).get(categoryId))
                .map(category -> category.types().get(typeId))
                .or(() -> Optional.ofNullable(fallback).flatMap(next -> next.typeName(section, categoryId, typeId)));
    }

    /**
     * The name of a value of an SMBIOS field.
     * @param field the field, such as {@code Processor Family}
     * @param value the value
     * @return the name, if the value is known
     */
    public Optional<String> fieldValue(String field, int value) {
        return Optional.ofNullable(fields.getOrDefault(field, Map.of()).get(value))
                .or(() -> Optional.ofNullable(fallback).flatMap(next -> next.fieldValue(field, value)));
    }

    /**
     * The names of the bits set in an SMBIOS bit field, such as a Firmware Characteristics Extension Byte.
     * @param field the field
     * @param bits the field's value
     * @return the names of the set bits that the table names, lowest bit first
     */
    public List<String> setBits(String field, int bits) {
        List<String> names = new ArrayList<>();
        for (int bit = 0; bit < Integer.SIZE; bit++) {
            if ((bits & (1 << bit)) != 0) {
                fieldValue(field, bit).ifPresent(names::add);
            }
        }
        return List.copyOf(names);
    }

    private static Map<Integer, Category> categories(Map<String, ComponentClassJsonHelper.Category> section) {
        Map<Integer, Category> byId = new HashMap<>();
        Optional.ofNullable(section).orElse(Map.of()).forEach((name, category) -> Optional.ofNullable(category)
                .flatMap(json -> Optional.ofNullable(json.id()).flatMap(ComponentClassTables::code))
                .ifPresent(id -> byId.put(id, new Category(name, codes(category.types())))));
        return Map.copyOf(byId);
    }

    private static Map<Integer, String> codes(Map<String, String> table) {
        Map<Integer, String> codes = new HashMap<>();
        Optional.ofNullable(table).orElse(Map.of()).forEach((key, name) -> code(key)
                .filter(code -> name != null)
                .ifPresent(code -> codes.put(code, name)));
        return Map.copyOf(codes);
    }

    private static Optional<Integer> code(String key) {
        try {
            return Optional.of(key.startsWith(BIT)
                    ? Integer.parseInt(key.substring(BIT.length()))
                    : Integer.decode(key));
        } catch (NumberFormatException e) {
            return Optional.empty();
        }
    }

    /**
     * A category of a registry and the names of its types.
     * @param name the category's name
     * @param types the type names, by type ID
     */
    private record Category(String name, Map<Integer, String> types) {
    }
}
