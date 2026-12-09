package paccor.cli.pv;

import paccor.cert.CertSpecVersion;
import picocli.CommandLine;

/**
 * Picocli converter for CertSpecVersion enum.
 */
public class CertSpecVersionConverter implements CommandLine.ITypeConverter<CertSpecVersion> {

    /**
     * Creates the converter.
     */
    public CertSpecVersionConverter() {
    }

    @Override
    public CertSpecVersion convert(String value) throws Exception {
        return CertSpecVersion.fromString(value);
    }
}
