package paccor.json;

import paccor.exception.JsonException;
import java.io.File;
import java.nio.file.Files;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.ObjectWriter;
import tools.jackson.databind.json.JsonMapper;

/**
 * The Jackson object mappers paccor reads and writes JSON with.
 */
public final class ObjectMapperFactory {
    private static final ThreadLocal<ObjectMapper> MAPPER =
            ThreadLocal.withInitial(ObjectMapperFactory::create);

    private ObjectMapperFactory() {}

    /**
     * Creates a mapper with paccor's ASN.1 module that accepts a single value where an array is expected.
     * @return a new mapper
     */
    public static final ObjectMapper create() {
        return JsonMapper.builder()
                .enable(DeserializationFeature.ACCEPT_SINGLE_VALUE_AS_ARRAY)
                .addModule(new JacksonAsn1Module())
                .build();
    }

    /**
     * The mapper of the current thread.
     * @return the mapper
     */
    public static ObjectMapper get() {
        return MAPPER.get();
    }

    /**
     * Converts a JSON tree to a type.
     * @param <T> the type
     * @param node the tree
     * @param type the type's class
     * @return the value
     */
    public static final <T> T fromJsonNode(JsonNode node, Class<T> type) {
        return get().convertValue(node, type);
    }

    /**
     * Converts a JSON tree to a type, without throwing.
     * @param <T> the type
     * @param node the tree
     * @param type the type's class
     * @return the value, or null if it cannot be converted
     */
    public static final <T> T fromJsonNodeSafe(JsonNode node, Class<T> type) {
        try {
            return fromJsonNode(node, type);
        } catch (Exception ignored) {
            return null;
        }
    }

    /**
     * Reads JSON text. A plain mapper is tried when paccor's mapper fails.
     * @param <T> the type
     * @param json the text
     * @param type the type's class
     * @return the value
     * @throws JsonException if neither mapper can read it
     */
    public static final <T> T fromJson(String json, Class<T> type) throws JsonException {
        return withOrWithoutModule(om -> {
            try {
                return om.readValue(json, type);
            } catch (JacksonException e) {
                throw new JsonException(e);
            }
        });
    }

    /**
     * Reads a JSON file. A plain mapper is tried when paccor's mapper fails.
     * @param <T> the type
     * @param jsonFile the file
     * @param type the type's class
     * @return the value
     * @throws JsonException if neither mapper can read it
     */
    public static final <T> T fromJson(File jsonFile, Class<T> type) throws JsonException {
        return withOrWithoutModule(om -> {
                try {
                    return om.readValue(jsonFile, type);
                } catch (JacksonException e) {
                    throw new JsonException(jsonFile.getAbsolutePath(), e);
                }
            });
    }

    /**
     * Reads JSON text, without throwing.
     * @param <T> the type
     * @param json the text
     * @param type the type's class
     * @return the value, or null if it cannot be read
     */
    public static final <T> T fromJsonSafe(String json, Class<T> type) {
        T result = null;
        try {
            result = fromJson(json, type);
        } catch (Exception ignored) {
            // intentionally ignored
        }
        return result;
    }

    /**
     * Reads a JSON file, without throwing.
     * @param <T> the type
     * @param jsonFile the file
     * @param type the type's class
     * @return the value, or null if it cannot be read
     */
    public static final <T> T fromJsonSafe(File jsonFile, Class<T> type) {
        T result = null;
        try {
            result = fromJson(jsonFile, type);
        } catch (Exception ignored) {
            // intentionally ignored
        }
        return result;
    }

    @FunctionalInterface
    private interface MapperReader<T> {
        T read(ObjectMapper mapper) throws JsonException;
    }

    private static <T> T withOrWithoutModule(MapperReader<T> read) throws JsonException {
        T value;

        try {
            value = withModule(read);
        } catch (JsonException exceptionWithModule) {
            try {
                value = withoutModule(read);
            } catch (JsonException exceptionWithoutModule) {
                exceptionWithModule.addSuppressed(exceptionWithoutModule);
                throw exceptionWithModule;
            }
        }

        return value;
    }

    private static <T> T withModule(MapperReader<T> read) throws JsonException {
        return read.read(get());
    }
    private static <T> T withoutModule(MapperReader<T> read) throws JsonException {
        return read.read(new ObjectMapper());
    }

    /**
     * Writes a value as indented JSON.
     * @param f the file
     * @param obj the value
     * @throws JsonException if the value cannot be written
     */
    public static final void write(File f, Object obj) throws JsonException {
        try {
            ObjectWriter om = ObjectMapperFactory.get().writerWithDefaultPrettyPrinter();
            Files.writeString(f.toPath(), om.writeValueAsString(obj));
        } catch (Exception e) {
            throw new JsonException(e);
        }
    }
}
