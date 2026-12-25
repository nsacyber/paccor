package paccor.json;

import com.fasterxml.jackson.annotation.JsonClassDescription;
import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;
import java.io.File;
import java.util.Map;
import lombok.Builder;
import lombok.NonNull;
import lombok.extern.jackson.Jacksonized;
import paccor.exception.JsonException;
import paccor.json.schema.ComponentClassSchema;

/**
 * The component-class.json file. The class value names of the TCG, SMBIOS and Storage component class registries,
 * and the values of SMBIOS structure fields those registries reference.
 * <pre>
 * "TCG": { "Microprocessor": { "ID": "0x00010000", "Types": { "0x00000002": "CPU", ... } }, ... }
 * "SMBIOS Fields": { "Processor Family": { "0x00C6": "Intel® Core™ i7 processor", ... }, ... }
 * </pre>
 * @param tcg the categories of the TCG Component Class Registry
 * @param smbios the structure types of the SMBIOS Component Class Registry
 * @param storage the interfaces of the Storage Component Class Registry
 * @param smbiosFields SMBIOS structure field values, by field name
 */
@Builder(toBuilder = true)
@Jacksonized
@JsonClassDescription("Names of component class values by component class registry, and of the SMBIOS structure "
        + "values those registries reference.")
@JsonFormat(with = JsonFormat.Feature.ACCEPT_CASE_INSENSITIVE_PROPERTIES)
@JsonIgnoreProperties(ignoreUnknown = true)
public record ComponentClassJsonHelper(
        @JsonProperty(ComponentClassSchema.TCG)
        @JsonPropertyDescription("Categories of the TCG Component Class Registry, by name.")
        Map<String, Category> tcg,
        @JsonProperty(ComponentClassSchema.SMBIOS)
        @JsonPropertyDescription("Structure types of the SMBIOS Component Class Registry, by name.")
        Map<String, Category> smbios,
        @JsonProperty(ComponentClassSchema.STORAGE)
        @JsonPropertyDescription("Interfaces of the Storage Component Class Registry, by name.")
        Map<String, Category> storage,
        @JsonProperty(ComponentClassSchema.SMBIOS_FIELDS)
        @JsonPropertyDescription("SMBIOS structure field values by field name, each a table of names by value.")
        Map<String, Map<String, String>> smbiosFields) {

    /**
     * A category of a component class registry.
     * @param id the class value bits the category sets, such as {@code 0x00010000}
     * @param types the names of the category's types, by the remaining class value bits
     */
    @JsonClassDescription("A category of a component class registry.")
    @JsonFormat(with = JsonFormat.Feature.ACCEPT_CASE_INSENSITIVE_PROPERTIES)
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Category(
            @JsonProperty(ComponentClassSchema.ID)
            @JsonPropertyDescription("The class value bits the category sets, in hex with a 0x prefix.")
            String id,
            @JsonProperty(ComponentClassSchema.TYPES)
            @JsonPropertyDescription("Type names by the remaining class value bits, in hex with a 0x prefix.")
            Map<String, String> types) {
    }

    /**
     * Reads a component-class.json file.
     * @param jsonFile the file
     * @return the tables
     * @throws JsonException if the file is not valid component-class.json
     */
    public static ComponentClassJsonHelper read(@NonNull final File jsonFile) throws JsonException {
        return ObjectMapperFactory.fromJson(jsonFile, ComponentClassJsonHelper.class);
    }

    /**
     * Reads component-class.json text.
     * @param json the text
     * @return the tables
     * @throws JsonException if the text is not valid component-class.json
     */
    public static ComponentClassJsonHelper read(@NonNull final String json) throws JsonException {
        return ObjectMapperFactory.fromJson(json, ComponentClassJsonHelper.class);
    }
}
