package paccor.exception;

import paccor.cli.ClientExitCodes;

/**
 * JSON input that could not be parsed. The exit code tells a parse error in input text from one in a named file.
 */
public class JsonException extends PaccorException {
    /**
     * Creates the exception for JSON text that could not be parsed.
     * @param cause the parser's error
     */
    public JsonException(Throwable cause) {
        super(ClientExitCodes.JSON_ERROR, "Could not parse JSON.", cause);
    }

    /**
     * Creates the exception for a JSON file that could not be parsed.
     * @param path the file
     * @param cause the parser's error
     */
    public JsonException(String path, Throwable cause) {
        super(ClientExitCodes.JSON_FILE_ERROR, "Could not parse JSON file: " + path, cause);
    }
}
