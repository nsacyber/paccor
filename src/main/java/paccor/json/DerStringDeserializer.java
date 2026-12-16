package paccor.json;

import java.io.IOException;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import org.bouncycastle.asn1.ASN1Primitive;
import paccor.tcg.credential.PlatformConfigurationV3;
import paccor.tcg.credential.TBBSecurityAssertions;
import paccor.tcg.credential.TCGPlatformSpecification;
import paccor.tcg.credential.TCGSpecificationVersion;
import paccor.tcg.credential.TCPASpecVersion;
import paccor.tcg.credential.TPMSecurityAssertions;
import paccor.tcg.credential.TPMSpecification;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.BeanProperty;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JavaType;
import tools.jackson.databind.ValueDeserializer;

/**
 * Reads a property of an ASN.1 type from the Base64 DER string {@link ASN1ObjectSerializer} writes, and any other JSON
 * with the type's own deserializer (for these types, the builder that reads structured JSON).
 */
public class DerStringDeserializer extends ValueDeserializer<Object> {
    private static final Map<Class<?>, Function<Object, ?>> DECODERS = Map.ofEntries(
            Map.entry(PlatformConfigurationV3.class, PlatformConfigurationV3::getInstance),
            Map.entry(TBBSecurityAssertions.class, TBBSecurityAssertions::getInstance),
            Map.entry(TCGPlatformSpecification.class, TCGPlatformSpecification::getInstance),
            Map.entry(TCGSpecificationVersion.class, TCGSpecificationVersion::getInstance),
            Map.entry(TCPASpecVersion.class, TCPASpecVersion::getInstance),
            Map.entry(TPMSecurityAssertions.class, TPMSecurityAssertions::getInstance),
            Map.entry(TPMSpecification.class, TPMSpecification::getInstance));

    private final Class<?> type;
    private final Function<Object, ?> decoder;

    /**
     * Creates the deserializer; Jackson specializes it for each property it is used on.
     */
    public DerStringDeserializer() {
        this(Object.class, null);
    }

    private DerStringDeserializer(Class<?> type, Function<Object, ?> decoder) {
        this.type = type;
        this.decoder = decoder;
    }

    /**
     * The factory that decodes a type from its ASN.1 form.
     * @param type the type
     * @return its {@code getInstance} factory; empty if the type is not registered
     */
    public static Optional<Function<Object, ?>> decoderFor(Class<?> type) {
        return Optional.ofNullable(DECODERS.get(type));
    }

    @Override
    public ValueDeserializer<?> createContextual(DeserializationContext context, BeanProperty property) {
        JavaType contextual = property != null ? property.getType() : context.getContextualType();
        Class<?> raw = contextual == null ? Object.class : contextual.getRawClass();
        return decoderFor(raw)
                .<ValueDeserializer<?>>map(found -> new DerStringDeserializer(raw, found))
                .orElseGet(() -> context.reportBadDefinition(raw, "No DER decoder is registered for " + raw.getName()));
    }

    @Override
    public Class<?> handledType() {
        return type;
    }

    @Override
    public Object deserialize(JsonParser p, DeserializationContext context) throws JacksonException {
        if (!p.hasToken(JsonToken.VALUE_STRING)) {
            return context.readValue(p, type);
        }
        String b64 = p.getString();
        try {
            return decoder.apply(ASN1Primitive.fromByteArray(Base64.getDecoder().decode(b64)));
        } catch (IOException | IllegalArgumentException | IllegalStateException e) {
            return context.handleWeirdStringValue(type, b64, "not Base64-encoded DER of %s: %s", type.getSimpleName(), e.getMessage());
        }
    }
}
