package paccor.json;

import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;
import paccor.json.schema.ComponentSchema;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import paccor.normalization.ComponentIdentifierV2Converter;
import paccor.tcg.credential.ComponentIdentifierV11Trait;
import paccor.tcg.credential.ComponentIdentifierV2;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.Trait;
import paccor.tcg.credential.TraitCollection;
import paccor.tcg.credential.TraitMap;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;
import tools.jackson.databind.node.ObjectNode;

/**
 * Reads a TraitMap: traits keyed by trait type.
 */
public class TraitMapDeserializer extends ValueDeserializer<TraitMap> {

    /**
     * Creates the deserializer.
     */
    public TraitMapDeserializer() {
    }

    @Override
    public TraitMap deserialize(JsonParser p, DeserializationContext context) throws JacksonException {
        if (p.hasToken(JsonToken.VALUE_STRING)) {
            return fromDer(p.getString(), context);
        }
        return Optional.ofNullable(context.readTree(p))
                .filter(node -> !node.isNull())
                .map(root -> {
                    TraitMap.TraitMapBuilder builder = TraitMap.builder();
                    JsonNode traitsNode = root.isObject() ? findTraitsNode(root) : root;
                    JsonNode legacyNode = root.isObject() ? root : null;
                    List<Trait<?, ?>> explicitTraits = collectExplicitTraits(builder, context, traitsNode);
                    if (isLegacyComponentIdentifier(legacyNode)) {
                        mergeLegacyComponentTraits(builder, legacyNode, explicitTraits, context);
                    }
                    return builder.build();
                })
                .orElseGet(() -> TraitMap.builder().build());
    }

    /**
     * Reads the Base64 DER string {@link ASN1ObjectSerializer} writes for a TraitMap.
     */
    private static TraitMap fromDer(String b64, DeserializationContext context) {
        try {
            return TraitMap.getInstance(ASN1Sequence.getInstance(Base64.getDecoder().decode(b64)));
        } catch (IllegalArgumentException | IllegalStateException e) {
            return (TraitMap) context.handleWeirdStringValue(TraitMap.class, b64, "not Base64-encoded DER of a TraitMap: %s", e.getMessage());
        }
    }

    private static JsonNode findTraitsNode(JsonNode root) {
        return JsonUtils.get(root, false, "traits")
                .filter(node -> node.isArray() || node.isObject())
                .orElse(null);
    }

    private static List<Trait<?, ?>> collectExplicitTraits(
            TraitMap.TraitMapBuilder builder,
            DeserializationContext context,
            JsonNode traitsNode) {
        if (traitsNode == null) {
            return List.of();
        }
        if (traitsNode.isArray()) {
            return StreamSupport.stream(traitsNode.spliterator(), false)
                    .map(traitNode -> readTrait(context, traitNode))
                    .filter(Objects::nonNull)
                    .peek(builder::trait)
                    .collect(Collectors.toList());
        }
        if (traitsNode.isObject()) {
            Trait<?, ?> trait = readTrait(context, traitsNode);
            if (trait != null) {
                builder.trait(trait);
                return List.of(trait);
            }
        }
        return List.of();
    }

    private static Trait<?, ?> readTrait(DeserializationContext context, JsonNode traitNode) {
        Class<? extends Trait<?, ?>> traitClass = TraitDeserializer.resolveTraitClass(context, traitNode);
        return Trait.getInstance(traitNode, traitClass);
    }

    private static boolean isLegacyComponentIdentifier(JsonNode legacyNode) {
        return legacyNode != null
                && legacyNode.isObject()
                && (JsonUtils.has(legacyNode, false,
                    ComponentSchema.Field.COMPONENT_CLASS_FIELD,
                    ComponentSchema.Field.MANUFACTURER_FIELD,
                    ComponentSchema.Field.MODEL_FIELD)
                || JsonUtils.has(legacyNode, false,
                    ComponentSchema.Field.COMPONENT_CLASS_FIELD,
                    ComponentSchema.Field.MODEL_FIELD)
                || JsonUtils.has(legacyNode, false,
                    ComponentSchema.Field.COMPONENT_CLASS_FIELD,
                    ComponentSchema.Field.MANUFACTURER_FIELD));
    }

    private static void mergeLegacyComponentTraits(
            TraitMap.TraitMapBuilder builder,
            JsonNode legacyNode,
            List<Trait<?, ?>> explicitTraits,
            DeserializationContext context) {
        ComponentIdentifierV2 v2 = tryParseLegacyV2(legacyNode, explicitTraits, context);
        if (v2 == null && !explicitTraits.isEmpty()) {
            context.reportInputMismatch(TraitMap.class, "The component's legacy fields could not be read alongside its traits.");
        }
        if (v2 == null) {
            return;
        }
        if (explicitTraits.isEmpty()) {
            builder.trait(ComponentIdentifierV11Trait.fromComponentIdentifierV2(v2));
            return;
        }

        Set<String> explicitKeys = explicitTraits.stream()
                .map(TraitMapDeserializer::keyFor)
                .collect(Collectors.toCollection(HashSet::new));
        TraitMap legacyTraits = ComponentIdentifierV2Converter.toTraitMap(v2);
        legacyTraits.flattenTraits().stream()
                .filter(t -> t != null && !explicitKeys.contains(keyFor(t)))
                .forEach(builder::trait);
    }

    private static String keyFor(Trait<?, ?> trait) {
        if (trait == null) return "";
        return trait.getTraitId()
                + "|" + trait.getTraitCategory()
                + "|" + trait.getTraitRegistry();
    }

    private static ComponentIdentifierV2 tryParseLegacyV2(
            JsonNode legacyNode,
            List<Trait<?, ?>> explicitTraits,
            DeserializationContext context) {
        ComponentIdentifierV2 v2 = ObjectMapperFactory.fromJsonNodeSafe(legacyNode, ComponentIdentifierV2.class);
        if (v2 != null) {
            return v2;
        }

        ObjectNode patched = patchLegacyComponentNode(legacyNode, explicitTraits, context);
        return ObjectMapperFactory.fromJsonNodeSafe(patched, ComponentIdentifierV2.class);
    }

    private static ObjectNode patchLegacyComponentNode(
            JsonNode legacyNode,
            List<Trait<?, ?>> explicitTraits,
            DeserializationContext context) {
        ObjectNode patched = context.getNodeFactory().objectNode();
        Optional<JsonNode> componentClassNode = JsonUtils.get(legacyNode, false, ComponentSchema.Field.COMPONENT_CLASS_FIELD);
        if (componentClassNode.isEmpty()) {
            return null;
        }
        patched.set(ComponentSchema.COMPONENT_CLASS, componentClassNode.get());
        putManufacturerOrModel(patched, legacyNode, explicitTraits, ComponentSchema.MANUFACTURER, "componentManufacturer",
                TCGObjectIdentifier.tcgTrCatComponentManufacturer);
        putManufacturerOrModel(patched, legacyNode, explicitTraits, ComponentSchema.MODEL, "componentModel",
                TCGObjectIdentifier.tcgTrCatComponentModel);
        if (patched.get("componentManufacturer") == null || patched.get("componentModel") == null) {
            return null;
        }

        copyOptionalField(legacyNode, patched, ComponentSchema.SERIAL, "componentSerial");
        copyOptionalField(legacyNode, patched, ComponentSchema.REVISION, "componentRevision");
        copyOptionalField(legacyNode, patched, ComponentSchema.MANUFACTURER_ID, "componentManufacturerId");
        copyOptionalField(legacyNode, patched, ComponentSchema.FIELD_REPLACEABLE, "fieldReplaceable");
        copyOptionalField(legacyNode, patched, ComponentSchema.ADDRESSES, "componentAddresses");
        copyOptionalField(legacyNode, patched, ComponentSchema.PLATFORM_CERT, "componentPlatformCert");
        copyOptionalField(legacyNode, patched, ComponentSchema.PLATFORM_CERT_URI, "componentPlatformCertUri");
        copyOptionalField(legacyNode, patched, ComponentSchema.STATUS, "status");
        return patched;
    }

    private static void putManufacturerOrModel(
            ObjectNode patched,
            JsonNode legacyNode,
            List<Trait<?, ?>> explicitTraits,
            String legacyField,
            String targetField,
            ASN1ObjectIdentifier category) {
        JsonUtils.get(legacyNode, false, legacyField)
                .ifPresentOrElse(
                        node -> patched.set(targetField, node),
                        () -> (new TraitCollection(explicitTraits)).firstStringWithCategory(category)
                                .ifPresent(value -> patched.put(targetField, value)));
    }

    private static void copyOptionalField(JsonNode source, ObjectNode target, String sourceField, String targetField) {
        JsonUtils.get(source, false, sourceField).ifPresent(node -> target.set(targetField, node));
    }
}
