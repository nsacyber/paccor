package paccor.json;

import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonClassDescription;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;
import java.io.File;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import lombok.Builder;
import lombok.extern.jackson.Jacksonized;
import paccor.json.schema.HardwareManifestSchema;
import paccor.normalization.ComponentIdentifierV2Converter;
import paccor.normalization.PlatformConfigurationNormalizer;
import paccor.tcg.credential.PlatformConfiguration;
import paccor.tcg.credential.ComponentIdentifierV2;
import paccor.tcg.credential.Definitions;
import paccor.tcg.credential.PlatformConfigurationV2;
import paccor.tcg.credential.PlatformConfigurationV3;
import paccor.tcg.credential.PlatformPropertiesV2;
import paccor.tcg.credential.TraitMap;
import tools.jackson.core.JacksonException;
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
     * @return HardwareManifestJsonHelper with populated data; null for null
     * @throws IllegalArgumentException if the file is not JSON, or a component or property in it cannot be read
     */
    public static HardwareManifestJsonHelper readComponents(File componentsJson) {
        if (componentsJson == null) return null;
        try {
            return fromJsonNode(ObjectMapperFactory.get().readTree(componentsJson));
        } catch (JacksonException e) {
            throw new IllegalArgumentException("Could not read components JSON " + componentsJson + ": " + e.getOriginalMessage(), e);
        }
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
     * Resolves the platform configuration V3 from a JSON node, falling back to V1/V2 canonicalization.
     * @param jsonString the JSON text
     * @param node the parsed JSON node
     * @param pcV1 the V1 configuration, possibly null
     * @param pcV2 the V2 configuration, possibly null
     * @return the V3 configuration, or null if no configuration could be resolved
     */
    private static PlatformConfigurationV3 resolvePcv3(String jsonString, JsonNode node, PlatformConfiguration pcV1, PlatformConfigurationV2 pcV2) {
        PlatformConfigurationV3 pcV3 = buildPcv3FromNode(node);
        if (pcV3 == null) {
            pcV3 = ObjectMapperFactory.fromJsonSafe(jsonString, PlatformConfigurationV3.class);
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

    private static List<TraitMap> readPlatformComponents(JsonNode comps) {
        List<JsonNode> nodes = asNodeList(comps);
        return IntStream.range(0, nodes.size())
                .mapToObj(index -> readComponent(nodes.get(index), "Component " + (index + 1) + " in " + HardwareManifestSchema.COMPONENTS))
                .toList();
    }

    /**
     * Reads a component in the trait form, or in the legacy form as a ComponentIdentifierV2. A component is never left
     * out: one that is in neither form fails the whole manifest, so a certificate cannot leave it out of the platform.
     * @param node the component
     * @param label names the component in the error
     * @return the component's traits
     * @throws IllegalArgumentException if the component cannot be read
     */
    private static TraitMap readComponent(JsonNode node, String label) {
        if (isTraitForm(node)) {
            return Optional.ofNullable(read(node, TraitMap.class, label))
                    .filter(traits -> !traits.isEmpty())
                    .orElseThrow(() -> new IllegalArgumentException(label + " has no traits."));
        }
        // The legacy fields become a ComponentIdentifierV11 trait
        return Optional.ofNullable(ObjectMapperFactory.fromJsonNodeSafe(node, TraitMap.class))
                .filter(traits -> !traits.isEmpty())
                .orElseGet(() -> ComponentIdentifierV2Converter.toTraitMap(read(node, ComponentIdentifierV2.class, label)));
    }

    private static boolean isTraitForm(JsonNode node) {
        return node.isArray() || JsonUtils.get(node, false, "traits").isPresent();
    }

    private static List<PlatformPropertiesV2> readPlatformProperties(JsonNode props) {
        List<JsonNode> nodes = asNodeList(props);
        return IntStream.range(0, nodes.size())
                .mapToObj(index -> read(nodes.get(index), PlatformPropertiesV2.class,
                        "Property " + (index + 1) + " in " + HardwareManifestSchema.PROPERTIES))
                .toList();
    }

    private static <T> T read(JsonNode node, Class<T> type, String label) {
        try {
            return Optional.ofNullable(ObjectMapperFactory.fromJsonNode(node, type))
                    .orElseThrow(() -> new IllegalArgumentException("it is empty"));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException(label + " could not be read: " + rootMessage(e), e);
        }
    }

    private static String rootMessage(Throwable e) {
        Throwable root = e;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        return Optional.ofNullable(root.getMessage()).orElse(root.getClass().getSimpleName());
    }

    /**
     * The entries of a list, at most {@link Definitions#MAX_COLLECTION_ELEMENTS} of them, the most paccor reads from a
     * certificate: a manifest compared with a certificate is held to the same bound.
     * @throws IllegalArgumentException if there are more
     */
    private static List<JsonNode> asNodeList(JsonNode node) {
        List<JsonNode> nodes = Optional.ofNullable(node)
                .filter(n -> !n.isNull())
                .map(n -> n.isArray()
                        ? JsonUtils.asStream(n.spliterator()).collect(Collectors.toList())
                        : List.of(n))
                .orElse(List.of());
        if (nodes.size() > Definitions.MAX_COLLECTION_ELEMENTS) {
            throw new IllegalArgumentException("The manifest lists " + nodes.size() + " entries where at most "
                    + Definitions.MAX_COLLECTION_ELEMENTS + " are read.");
        }
        return nodes;
    }
}