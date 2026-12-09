package paccor.cli.pv;

import paccor.cert.CertKind;
import picocli.CommandLine;

/**
 * Reads a certificate kind (AC or PKC), ignoring case.
 */
public class CertKindConverter implements CommandLine.ITypeConverter<CertKind> {

    /**
     * Creates the converter.
     */
    public CertKindConverter() {
    }

    @Override
    public CertKind convert(String value) throws Exception {
        return CertKind.valueOf(value.toUpperCase());
    }
}
