package paccor.json;

import paccor.cert.CertTypeResolver;
import paccor.cert.PlatformCertificate;
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import paccor.model.CertificateReference;
import paccor.tcg.credential.Trait;
import paccor.tcg.credential.TraitMap;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.exc.JacksonIOException;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;

/**
 * Shared implementation for certificate-backed TraitMap fields.
 */
abstract class CertificateBackedTraitMapDeserializer extends ValueDeserializer<TraitMap> {
    @Override
    public TraitMap deserialize(JsonParser p, DeserializationContext context) throws JacksonException {
        JsonNode root = context.readTree(p);
        TraitMap.TraitMapBuilder builder = TraitMap.builder();
        List<CertificateReference> referenceObjects = new ArrayList<>();

        if (root == null || root.isNull()) {
            return buildResolvedCollection(builder, referenceObjects);
        }

        for (JsonNode node : elements(root)) {
            if (node == null || node.isNull()) {
                continue;
            }

            Optional<String> filePath = JsonUtils.get(node, false, "file")
                    .flatMap(JsonUtils::onlyNotBlankString)
                    .map(JsonNode::asString)
                    .map(String::trim);

            if (filePath.isPresent()) {
                addFileBackedTrait(builder, referenceObjects, filePath.get(), node);
            } else {
                Class<? extends Trait<?, ?>> traitClass = TraitDeserializer.resolveTraitClass(context, node);
                Optional.ofNullable(Trait.getInstance(node, traitClass))
                        .ifPresent(builder::trait);
            }
        }

        return buildResolvedCollection(builder, referenceObjects);
    }

    @Override
    public TraitMap getNullValue(DeserializationContext ctxt) {
        return buildResolvedCollection(TraitMap.builder(), new ArrayList<>());
    }

    private static List<JsonNode> elements(JsonNode root) {
        JsonNode traitsNode = root.isObject()
                ? JsonUtils.get(root, false, "traits").orElse(root)
                : root;

        return traitsNode.isArray()
                ? JsonUtils.asStream(traitsNode.spliterator()).collect(Collectors.toList())
                : List.of(traitsNode);
    }

    private void addFileBackedTrait(
            TraitMap.TraitMapBuilder builder,
            List<CertificateReference> referenceObjects,
            String filename,
            JsonNode node) throws JacksonException {
        File file = new File(filename);
        PlatformCertificate certificate = PlatformCertificate.load(file);
        if (certificate == null) {
            throw JacksonIOException.construct(new IOException("Could not read certificate file: " + filename));
        }

        validateCertificate(file, certificate, node);
        CertificateReference referenceObject = toReference(file, certificate, node);
        if (referenceObject != null) {
            builder.trait(referenceObject.toTrait());
            referenceObjects.add(referenceObject);
        }
    }

    /**
     * The trait map to return, keeping the certificates that were read.
     * @param builder the traits read
     * @param referenceObjects the certificates read from files
     * @return the trait map
     */
    protected TraitMap buildResolvedCollection(
            TraitMap.TraitMapBuilder builder,
            List<CertificateReference> referenceObjects) {
        return new ResolvedCertificateReferenceMap(
                builder.build().getTraits(),
                referenceObjects);
    }

    /**
     * Checks a certificate read from a file before it is used. Does nothing by default.
     * @param file the file
     * @param certificate the certificate read from it
     * @param node the JSON entry that named the file
     * @throws JacksonException if the certificate cannot be used here
     */
    protected void validateCertificate(
            File file,
            PlatformCertificate certificate,
            JsonNode node) throws JacksonException {}

    /**
     * A reference to a certificate read from a file.
     * @param file the file
     * @param certificate the certificate read from it
     * @param node the JSON entry that named the file
     * @return the reference
     * @throws JacksonException if no reference can be made
     */
    protected CertificateReference toReference(
            File file,
            PlatformCertificate certificate,
            JsonNode node) throws JacksonException {
        return CertTypeResolver.toReference(certificate);
    }
}
