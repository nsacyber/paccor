package paccor.json;

import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonClassDescription;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;
import java.io.File;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Collectors;
import lombok.Builder;
import lombok.extern.jackson.Jacksonized;
import paccor.json.schema.HardwareManifestSchema;
import paccor.normalization.ComponentIdentifierV2Converter;
import paccor.normalization.PlatformConfigurationNormalizer;
import paccor.tcg.credential.PlatformConfiguration;
import paccor.tcg.credential.ComponentIdentifierV2;
import paccor.tcg.credential.PlatformConfigurationV2;
import paccor.tcg.credential.PlatformConfigurationV3;
import paccor.tcg.credential.PlatformPropertiesV2;
import paccor.tcg.credential.TraitMap;
import tools.jackson.databind.JsonNode;

/**
 * The components JSON file (hardware manifest), read as whichever platform configuration version it holds.
 * @param pcV1 the version 1 platform configuration
 * @param pcV2 the version 2 platform configuration
 * @param pcV3 the version 3 platform configuration
 * @param platformTraits the platform identifiers
 */
@Builder(toBuilder = true)
@Jacksonized
@JsonClassDescription("Top-level JSON input for hardware manifest content, including v2 and v3 platform configuration forms.")
@JsonFormat(with = JsonFormat.Feature.ACCEPT_CASE_INSENSITIVE_PROPERTIES)
@JsonIgnoreProperties(ignoreUnknown = true)
public record HardwareManifestJsonHelper(
        @JsonPropertyDescription("Platform Configuration Version 1 details.")
        PlatformConfiguration pcV1,
        @JsonPropertyDescription("Platform Configuration Version 2 details.")
        PlatformConfigurationV2 pcV2,
        @JsonPropertyDescription("Platform Configuration Version 3 details.")
        PlatformConfigurationV3 pcV3,
        @JsonPropertyDescription("Trait-based platform identifier data derived from the hardware manifest.")
        TraitMap platformTraits) {

    /**
     * Read a hardware manifest from JSON text.
     * @param json hardware manifest JSON
     * @return the manifest, or null if the text is empty or not valid JSON
     */
    public static HardwareManifestJsonHelper fromJson(String json) {
        return Optional.ofNullable(json)
                .filter(text -> !text.isBlank())
                .flatMap(HardwareManifestJsonHelper::readJsonNode)
                .map(HardwareManifestJsonHelper::fromJsonNode)
                .orElse(null);
    }

    private static Optional<JsonNode> readJsonNode(String json) {
        try {
            return Optional.ofNullable(ObjectMapperFactory.get().readTree(json));
        } catch (Exception ignored) {
            return Optional.empty();
        }
    }

    /**
     * Reads a hardware manifest, trying each platform configuration version.
     * @param node the JSON, possibly null
     * @return the manifest; null for null
     */
    public static HardwareManifestJsonHelper fromJsonNode(JsonNode node) {
        if (node == null || node.isNull()) return null;
        String jsonString = node.toString();

        HardwareManifestJsonHelper.HardwareManifestJsonHelperBuilder hwManifest = HardwareManifestJsonHelper.builder();
        PlatformConfiguration pcV1 = ObjectMapperFactory.fromJsonSafe(jsonString, PlatformConfiguration.class);
        PlatformConfigurationV2 pcV2 = ObjectMapperFactory.fromJsonSafe(jsonString, PlatformConfigurationV2.class);
        PlatformConfigurationV3 pcV3 = resolvePcv3(jsonString, node, pcV1, pcV2);
        hwManifest.pcV1(pcV1);
        hwManifest.pcV2(pcV2);
        hwManifest.pcV3(pcV3);
        TraitMap traits = SubjectAlternativeNameJson.readPlatformTraits(node);
        if (traits != null && !traits.isEmpty()) {
            hwManifest.platformTraits(traits);
        }
        return hwManifest.build();
    }

    /**
     * Reads components from a JSON file.
     * @param componentsJson file to read
     * @return HardwareManifestJsonHelper with populated data
     */
    public static HardwareManifestJsonHelper readComponents(File componentsJson) {
        if (componentsJson == null) return null;

        PlatformConfiguration pcV1 = ObjectMapperFactory.fromJsonSafe(componentsJson, PlatformConfiguration.class);
        PlatformConfigurationV2 pcV2 = ObjectMapperFactory.fromJsonSafe(componentsJson, PlatformConfigurationV2.class);
        PlatformConfigurationV3 pcV3 = resolvePcv3(componentsJson, pcV1, pcV2);
        TraitMap traits = SubjectAlternativeNameJson.readPlatformTraits(componentsJson);

        return HardwareManifestJsonHelper.builder()
                .pcV1(pcV1)
                .pcV2(pcV2)
                .pcV3(pcV3)
                .platformTraits(traits == null || traits.isEmpty() ? null : traits)
                .build();
    }

    private static PlatformConfigurationV3 buildPcv3FromNode(JsonNode root) {
        if (root == null || root.isNull()) return null;
        JsonNode comps = JsonUtils.get(root, false, HardwareManifestSchema.Field.COMPONENTS_FIELD).orElse(null);
        JsonNode props = JsonUtils.get(root, false, HardwareManifestSchema.Field.PROPERTIES_FIELD).orElse(null);

        PlatformConfigurationV3.PlatformConfigurationV3Builder b = PlatformConfigurationV3.builder();
        readPlatformComponents(comps).forEach(b::platformComponent);
        List<PlatformPropertiesV2> properties = readPlatformProperties(props);
        if (!properties.isEmpty()) {
            b.platformProperties(properties);
        }
        PlatformConfigurationV3 pcv3 = b.build();
        return PlatformConfigurationNormalizer.hasContent(pcv3) ? pcv3 : null;
    }

    /**
     * Given multiple options, choose V3 over V2 over V1.
     * @param jsonString JSON string
     * @param node JSON node
     * @param pcV1 platform configuration v1
     * @param pcV2 platform configuration v2
     * @return platform configuration v3
     */
    private static PlatformConfigurationV3 resolvePcv3(String jsonString, JsonNode node, PlatformConfiguration pcV1, PlatformConfigurationV2 pcV2) {
        PlatformConfigurationV3 pcV3 = buildPcv3FromNode(node);
        if (pcV3 == null) {
            pcV3 = ObjectMapperFactory.fromJsonSafe(jsonString, PlatformConfigurationV3.class);
        }
        return pcV3 != null ? pcV3 : canonicalize(pcV1, pcV2);
    }

    private static PlatformConfigurationV3 resolvePcv3(File componentsJson, PlatformConfiguration pcV1, PlatformConfigurationV2 pcV2) {
        PlatformConfigurationV3 pcV3 = readJsonNode(componentsJson)
                .map(HardwareManifestJsonHelper::buildPcv3FromNode)
                .orElse(null);
        if (pcV3 == null) {
            pcV3 = ObjectMapperFactory.fromJsonSafe(componentsJson, PlatformConfigurationV3.class);
        }
        return pcV3 != null ? pcV3 : canonicalize(pcV1, pcV2);
    }

    private static PlatformConfigurationV3 canonicalize(PlatformConfiguration pcV1, PlatformConfigurationV2 pcV2) {
        if (PlatformConfigurationNormalizer.hasContent(pcV2)) {
            return PlatformConfigurationNormalizer.canonicalize(pcV2);
        }
        if (PlatformConfigurationNormalizer.hasContent(pcV1)) {
            return PlatformConfigurationNormalizer.canonicalize(pcV1);
        }
        return null;
    }

    private static Optional<JsonNode> readJsonNode(File componentsJson) {
        try {
            return Optional.ofNullable(ObjectMapperFactory.get().readTree(componentsJson));
        } catch (Exception ignored) {
            return Optional.empty();
        }
    }

    private static List<TraitMap> readPlatformComponents(JsonNode comps) {
        return asNodeList(comps).stream()
                .map(HardwareManifestJsonHelper::readTraitMap)
                .filter(tm -> tm != null && !tm.isEmpty())
                .collect(Collectors.toList());
    }

    private static TraitMap readTraitMap(JsonNode node) {
        TraitMap tm = ObjectMapperFactory.fromJsonNodeSafe(node, TraitMap.class);
        if (tm != null && !tm.isEmpty()) {
            return tm;
        }

        ComponentIdentifierV2 v2 = ObjectMapperFactory.fromJsonNodeSafe(node, ComponentIdentifierV2.class);
        return v2 != null ? ComponentIdentifierV2Converter.toTraitMap(v2) : null;
    }

    private static List<PlatformPropertiesV2> readPlatformProperties(JsonNode props) {
        return asNodeList(props).stream()
                .map(p -> ObjectMapperFactory.fromJsonNodeSafe(p, PlatformPropertiesV2.class))
                .filter(Objects::nonNull)
                .collect(Collectors.toList());
    }

    private static List<JsonNode> asNodeList(JsonNode node) {
        return Optional.ofNullable(node)
                .filter(n -> !n.isNull())
                .map(n -> n.isArray()
                        ? JsonUtils.asStream(n.spliterator()).collect(Collectors.toList())
                        : List.of(n))
                .orElse(List.of());
    }
}