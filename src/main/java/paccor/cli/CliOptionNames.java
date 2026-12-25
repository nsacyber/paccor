package paccor.cli;

/**
 * The command-line option names, shared by the commands and their messages.
 */
public final class CliOptionNames {

    /**
     * Not instantiated: the class has only static members.
     */
    private CliOptionNames() {
    }

    /**
     * Logging level, such as {@code INFO} or {@code FINE}.
     */
    public static final String LOG_LEVEL_LONG = "--log-level";
    /**
     * File to write logs to, in addition to the console.
     */
    public static final String LOG_FILE_LONG = "--log-file";
    /**
     * Suppresses console logging.
     */
    public static final String QUIET_LONG = "--quiet";
    /**
     * Short form of {@link #QUIET_LONG}.
     */
    public static final String QUIET_SHORT = "-q";
    /**
     * Attributes JSON file for {@code certgen}.
     */
    public static final String ATTRIBUTES_JSON_LONG = "--attributes-json";
    /**
     * Short form of {@link #ATTRIBUTES_JSON_LONG}.
     */
    public static final String ATTRIBUTES_JSON_SHORT = "-p";
    /**
     * Components JSON file (hardware manifest): the platform's components for {@code certgen}, or the components to check a certificate against for {@code validate}.
     */
    public static final String COMPONENTS_JSON_LONG = "--components-json";
    /**
     * Short form of {@link #COMPONENTS_JSON_LONG}.
     */
    public static final String COMPONENTS_JSON_SHORT = "-c";
    /**
     * Extensions JSON file for {@code certgen}.
     */
    public static final String EXTENSIONS_JSON_LONG = "--extensions-json";
    /**
     * Short form of {@link #EXTENSIONS_JSON_LONG}.
     */
    public static final String EXTENSIONS_JSON_SHORT = "-x";
    /**
     * Existing platform information model, as JSON, to start {@code certgen} from.
     */
    public static final String IN_PLATFORM_MODEL_LONG = "--in-platform-model";
    /**
     * Input to-be-signed envelope: merged by {@code certgen}, signed by {@code assemble}.
     */
    public static final String IN_LONG = "--in";
    /**
     * Short form of {@link #IN_LONG}.
     */
    public static final String IN_SHORT = "-i";
    /**
     * Issuer (signer) certificate file.
     */
    public static final String ISSUER_CERT_LONG = "--issuer-cert";
    /**
     * Short form of {@link #ISSUER_CERT_LONG}.
     */
    public static final String ISSUER_CERT_SHORT = "-P";
    /**
     * Holder certificate (EK certificate, or the previous platform certificate) or subject certificate file.
     */
    public static final String HOLDER_CERT_LONG = "--holder-cert";
    /**
     * Short form of {@link #HOLDER_CERT_LONG}.
     */
    public static final String HOLDER_CERT_SHORT = "-e";
    /**
     * Subject public key file for a platform key certificate.
     */
    public static final String SUBJECT_KEY_LONG = "--subject-key";
    /**
     * Subject distinguished name for a platform key certificate.
     */
    public static final String SUBJECT_DN_LONG = "--subject-dn";
    /**
     * Certificate kind: attribute certificate (AC) or public key certificate (PKC).
     */
    public static final String CERT_KIND_LONG = "--cert-kind";
    /**
     * Alternative name of {@link #CERT_KIND_LONG}.
     */
    public static final String CERT_KIND_LONG_ALT = "--kind";
    /**
     * Platform certificate type: base, delta or rebase.
     */
    public static final String CERT_TYPE_LONG = "--cert-type";
    /**
     * Alternative name of {@link #CERT_TYPE_LONG}.
     */
    public static final String CERT_TYPE_LONG_ALT = "--type";
    /**
     * Certificate serial number.
     */
    public static final String SERIAL_LONG = "--serial";
    /**
     * Short form of {@link #SERIAL_LONG}.
     */
    public static final String SERIAL_SHORT = "-N";
    /**
     * Start of the validity window.
     */
    public static final String NOT_BEFORE_LONG = "--not-before";
    /**
     * Short form of {@link #NOT_BEFORE_LONG}.
     */
    public static final String NOT_BEFORE_SHORT = "-b";
    /**
     * End of the validity window.
     */
    public static final String NOT_AFTER_LONG = "--not-after";
    /**
     * Short form of {@link #NOT_AFTER_LONG}.
     */
    public static final String NOT_AFTER_SHORT = "-a";
    /**
     * Signature algorithm for a new certificate.
     */
    public static final String SIG_ALG_LONG = "--sig-alg";
    /**
     * Earlier name of {@link #SIG_ALG_LONG}, still accepted.
     */
    public static final String SIG_PROFILE_LONG = "--sig-profile";
    /**
     * Hash algorithm for a new certificate, combined with a signature scheme.
     */
    public static final String HASH_ALG_LONG = "--hash-alg";
    /**
     * Output file.
     */
    public static final String FILE_OUT_LONG = "--out";
    /**
     * Short form of {@link #FILE_OUT_LONG}.
     */
    public static final String FILE_OUT_SHORT = "-f";
    /**
     * Checks the model and the built to-be-signed structure before {@code certgen} writes them.
     */
    public static final String FINALIZE_LONG = "--finalize";
    /**
     * Allows the output file to be the input file.
     */
    public static final String OVERWRITE_IN_PLACE_LONG = "--overwrite-in-place";
    /**
     * Alternative name of {@link #IN_LONG} for {@code assemble}.
     */
    public static final String TBS_LONG = "--tbs";
    /**
     * Writes the certificate as PEM instead of DER.
     */
    public static final String PEM_LONG = "--pem";
    /**
     * Encoding of an ECDSA signature from a signer: DER or P1363.
     */
    public static final String SIG_ENCODING_LONG = "--sig-encoding";
    /**
     * Detached signature, Base64-encoded, to assemble the certificate with.
     */
    public static final String SIGNATURE_LONG = "--signature";
    /**
     * Private key file to sign with: PKCS #8, PKCS #1 or PKCS #12.
     */
    public static final String LOCAL_KEY_LONG = "--local-key";
    /**
     * Short form of {@link #LOCAL_KEY_LONG}.
     */
    public static final String LOCAL_KEY_SHORT = "-k";
    /**
     * Password of a PKCS #12 key file.
     */
    public static final String LOCAL_KEY_PASSWORD_LONG = "--local-key-password";
    /**
     * File holding the password of a PKCS #12 key file.
     */
    public static final String LOCAL_KEY_PASSWORD_FILE_LONG = "--local-key-password-file";
    /**
     * PKCS #11 module (shared library) to sign with.
     */
    public static final String PKCS11_MODULE_LONG = "--pkcs11-module";
    /**
     * PKCS #11 slot list index.
     */
    public static final String PKCS11_SLOT_LONG = "--pkcs11-slot";
    /**
     * PKCS #11 token label.
     */
    public static final String PKCS11_TOKEN_LABEL_LONG = "--pkcs11-token-label";
    /**
     * Alias (label) of the private key on the token.
     */
    public static final String PKCS11_KEY_ALIAS_LONG = "--pkcs11-key-alias";
    /**
     * ID (CKA_ID) of the private key on the token, in hex.
     */
    public static final String PKCS11_KEY_ID_LONG = "--pkcs11-key-id";
    /**
     * PIN of the PKCS #11 token.
     */
    public static final String PKCS11_PIN_LONG = "--pkcs11-pin";
    /**
     * File holding the PIN of the PKCS #11 token.
     */
    public static final String PKCS11_PIN_FILE_LONG = "--pkcs11-pin-file";
    /**
     * URL of a remote signing service.
     */
    public static final String REMOTE_URL_LONG = "--remote-url";
    /**
     * Authorization for the remote signing service, such as {@code bearer:TOKEN}.
     */
    public static final String REMOTE_AUTH_LONG = "--remote-auth";
    /**
     * Timeout for the remote signing service, in milliseconds.
     */
    public static final String REMOTE_TIMEOUT_LONG = "--remote-timeout";
    /**
     * Earlier name of the platform certificate file option, still accepted.
     */
    public static final String X509V2_ATTR_CERT_LONG = "--x509v2AttrCert";
    /**
     * Platform certificate file to validate.
     */
    public static final String PKC_PLATFORM_CERT_LONG = "--pkcPlatformCert";
    /**
     * Short form of the platform certificate file option.
     */
    public static final String PLATFORM_CERT_FILE_SHORT = "-X";
    /**
     * Earlier name of {@link #ISSUER_CERT_LONG} for {@code validate}, still accepted.
     */
    public static final String PUBLIC_KEY_CERT_LONG = "--publicKeyCert";
    /**
     * How components are compared: NORMALIZED or RAW.
     */
    public static final String COMPONENT_MATCHER_LONG = "--component-matcher";
    /**
     * Validates without comparing components.
     */
    public static final String SKIP_COMPONENT_VALIDATION_LONG = "--skip-component-validation";
    /**
     * Previous platform certificate file. Repeatable, and globs are allowed for {@code validate}.
     */
    public static final String PREV_PCERT_LONG = "--prev-pcert";
    /**
     * Trust anchor or intermediate CA certificate file. Repeatable; globs allowed.
     */
    public static final String TRUST_ANCHOR_LONG = "--trust-anchor";
    /**
     * CRL file for revocation checking. Repeatable; globs allowed.
     */
    public static final String CRL_LONG = "--crl";
    /**
     * How validity windows are enforced: IGNORED, INFORMATIONAL or ENFORCED.
     */
    public static final String VALIDITY_POLICY_LONG = "--validity-policy";
    /**
     * Accepted signature algorithms, highest priority first.
     */
    public static final String ACCEPT_SIG_ALG_LONG = "--accept-sig-alg";
    /**
     * Accepted hash algorithms, highest priority first.
     */
    public static final String ACCEPT_HASH_ALG_LONG = "--accept-hash-alg";
    /**
     * How the accepted algorithm lists are applied: IGNORED, INFORMATIONAL or ENFORCED.
     */
    public static final String ALGORITHM_POLICY_LONG = "--algorithm-policy";
    /**
     * Time to evaluate validity, issuer paths and CRL freshness at (RFC 3339).
     */
    public static final String REFERENCE_TIME_LONG = "--reference-time";
    /**
     * Certificate file to view.
     */
    public static final String CERTIFICATE_LONG = "--certificate";
    /**
     * Reports how {@code view} decodes the input, field by field.
     */
    public static final String DIAGNOSE_LONG = "--diagnose";
    /**
     * Lists the components {@code view} shows, read as their component class registry defines them.
     */
    public static final String LIST_COMPONENTS_LONG = "--list-components";
    /**
     * Component trait category to leave out of component matching.
     */
    public static final String IGNORE_TRAIT_CATEGORY_LONG = "--ignore-trait-category";
    /**
     * Leaves the VPD segment of PCIe values out of component matching.
     */
    public static final String IGNORE_PCIE_VPD_LONG = "--ignore-pcie-vpd";
    /**
     * Accept components the platform reports that the certificate does not list.
     */
    public static final String ALLOW_UNCERTIFIED_COMPONENTS_LONG = "--allow-uncertified-components";

}
