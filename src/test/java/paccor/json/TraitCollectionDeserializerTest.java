package paccor.json;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.tcg.credential.AttributeStatus;
import paccor.tcg.credential.StatusTrait;
import paccor.tcg.credential.TraitCollection;
import paccor.tcg.credential.UTF8StringTrait;
import tools.jackson.databind.ObjectMapper;

public class TraitCollectionDeserializerTest {
    @Test
    public void testDeserializeArray() {
        String json = """
            [
                {
                    "status": "ATTRIBUTESTATUS_ADDED"
                },
                {
                    "utf8": "Test String Value"
                }
            ]
            """;
        ObjectMapper mapper = ObjectMapperFactory.create();
        TraitCollection collection = mapper.readValue(json, TraitCollection.class);

        Assertions.assertNotNull(collection);
        Assertions.assertEquals(2, collection.size());
        Assertions.assertInstanceOf(StatusTrait.class, collection.get(0));
        Assertions.assertInstanceOf(UTF8StringTrait.class, collection.get(1));
    }

    @Test
    public void testDeserializeObject() {
        String json = """
            {
                "traits": [
                    {
                        "status": "ATTRIBUTESTATUS_ADDED"
                    }
                ]
            }
            """;
        ObjectMapper mapper = ObjectMapperFactory.create();
        TraitCollection collection = mapper.readValue(json, TraitCollection.class);

        Assertions.assertNotNull(collection);
        Assertions.assertEquals(1, collection.size());
        Assertions.assertEquals(1, collection.asList().size());
        Assertions.assertInstanceOf(StatusTrait.class, collection.get(0));
        Assertions.assertInstanceOf(AttributeStatus.class, collection.firstTraitValue(StatusTrait.class).orElseThrow());
    }

    @Test
    public void testDeserializeSingleObjectInTraits() {
        String json = """
            {
                "traits": {
                    "status": "ATTRIBUTESTATUS_ADDED"
                }
            }
            """;
        ObjectMapper mapper = ObjectMapperFactory.create();
        TraitCollection collection = mapper.readValue(json, TraitCollection.class);

        Assertions.assertNotNull(collection);
        Assertions.assertEquals(1, collection.size());
        Assertions.assertInstanceOf(StatusTrait.class, collection.get(0));
    }

    @Test
    public void testDeserializeEmpty() {
        String json = "[]";
        ObjectMapper mapper = ObjectMapperFactory.create();
        TraitCollection collection = mapper.readValue(json, TraitCollection.class);

        Assertions.assertNotNull(collection);
        Assertions.assertTrue(collection.isEmpty());
    }

    @Test
    public void testDeserializeNull() {
        String json = "null";
        ObjectMapper mapper = ObjectMapperFactory.create();
        TraitCollection collection = mapper.readValue(json, TraitCollection.class);

        Assertions.assertNotNull(collection);
        Assertions.assertTrue(collection.isEmpty());
    }
}
