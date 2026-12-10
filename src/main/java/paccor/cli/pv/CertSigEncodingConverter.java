package paccor.cli.pv;

import paccor.cert.CertSigEncoding;
import picocli.CommandLine;

/**
 * Reads a signature encoding (DER or P1363), ignoring case.
 */
public class CertSigEncodingConverter implements CommandLine.ITypeConverter<CertSigEncoding> {

    /**
     * Creates the converter.
     */
    public CertSigEncodingConverter() {
    }

    @Override
    public CertSigEncoding convert(String value) throws Exception {
        return CertSigEncoding.valueOf(value.toUpperCase());
    }
}
