# CLI Commands

Use this page to view the command options in one place.

## Command map

| Command | Purpose | Typical next step |
| --- | --- | --- |
| `paccor certgen` | Build or update a to-be-signed envelope from JSON inputs and certificate context. | Run `paccor assemble` |
| `paccor assemble` | Turn an envelope into a signed certificate or stub. | Run `paccor validate` or `paccor view` |
| `paccor validate` | Check signature, profile structure, and component matching. | Use in CI or manufacturing checks |
| `paccor view` | Print a compact human-readable summary of a certificate. | Use during debugging or review |

## Global options

These options are accepted by each command:

| Option | Meaning |
| --- | --- |
| `--log-level` | JUL logging level, such as `FINE`, `FINER`, `INFO`, or `WARNING`. `FINE` and more verbose levels also enable extra validation detail in `validate`. |
| `--log-file` | Write logs to a file. |
| `-q`, `--quiet` | Suppress normal output. |
| `-h`, `--help` | Show command help. |
| `-V`, `--version` | Print the version. |

## `paccor certgen`

Builds a JSON envelope that contains:

- the certificate kind and specification version
- the finalized TBS bytes when enough input is available
- a serialized `PlatformCertificateInformationModel`
- the signature `AlgorithmIdentifier`
- `--sig-alg` (earlier name `--sig-profile`) chooses the signature algorithm and `--hash-alg` its hash; see [Naming an algorithm](signing-algorithms.md#naming-an-algorithm). If you omit both, paccor infers the algorithm from `--issuer-cert`, or reuses the algorithm recorded in the envelope passed with `--in`. If neither is available, no signature algorithm is set and the TBS cannot be finalized.
- Use [Signing Algorithms](signing-algorithms.md) to see the profile IDs and the other accepted forms.
- `--accept-sig-alg`, `--accept-hash-alg` and `--algorithm-policy` (default `ENFORCED`) limit which algorithms `certgen` may choose; see [Accepted algorithm lists](signing-algorithms.md#accepted-algorithm-lists).
- `--serial` is read as hexadecimal: `--serial 2001` gives serial number 0x2001 (8193).
- `--not-before` and `--not-after` (`yyyyMMdd`) are the start of that day in UTC.
- Every component and property in `--components-json` must be readable. One that is not, such as a component with a malformed MAC address, stops `certgen`. A file that is not JSON stops `certgen`. So does a list of more than 4096 components or properties.
- A component class value or platform class must fit in its 4 octets. A shorter value gets leading zeros. A longer one is refused unless its extra leading octets are zero.
- Boolean fields, such as `FIELDREPLACEABLE`, accept only `true` or `false`.

What you see when you type `paccor certgen -h`:

{%
include-markdown "./_generated/cli-help/certgen.md"
%}

Example usage:

```bash
paccor certgen \
  --kind AC
  --issuer-cert TestCA.cert.example.pem \
  --holder-cert TCG_EK_ecc_p384_P-384_Test.pem \
  --attributes-json localhost-policyreference-v2.json \
  --components-json componentswithtraits.json \
  --extensions-json extentions.json \
  --sig-profile rsa-sha256 \
  --finalize \
  --out example-envelope.json
```

For PKC generation, `--subject-key` can provide a DER or PEM `SubjectPublicKeyInfo` directly, with `--subject-dn` supplying its X.500 subject name. The DN may instead come from a platform model supplied with `--in-platform-model`. These options are mutually exclusive with `--holder-cert`.

### Delta and rebase certificates

Pass the certificate the new one builds on with `--prev-pcert`. It must name exactly one readable platform certificate. Use `previousPlatformCertificates` JSON for additional history.

`certgen` does not check the previous certificate's signature, because it may come from a different CA than `--issuer-cert`. Before issuing, check it with `validate`, using the CA that signed it:

```bash
paccor validate \
  --x509v2AttrCert example-cert.pem \
  --issuer-cert TestCA.cert.example.pem \
  --skip-component-validation
```

Add `--trust-anchor` and `--crl` to that command to also check the issuer's trust path and revocation.

## `paccor assemble`

Consumes an envelope and produces the signed certificate. You must choose exactly one signing mode:

- local private key with `--local-key`
- PKCS#11 token with `--pkcs11-module`
- remote signer with `--remote-url`
- detached signature with `--signature`
- See [Signing Modes](../tutorials/signing-options.md) for sample usage of PKCS#11, remote, detached, and local key signature modes.

- `assemble` will stop if the signature and issuer certificate do not match.
- Before signing, `assemble` checks the envelope and exits with a validation failure if the TBS data or the signature algorithm is missing, `sha256OfTbs` does not match the TBS data, the TBS data does not parse as the stated certificate type, or the algorithm inside the TBS differs from the envelope's.
- The envelope's signature algorithm must be accepted (`--accept-sig-alg`, `--accept-hash-alg`, `--algorithm-policy`, default `ENFORCED`); see [Accepted algorithm lists](signing-algorithms.md#accepted-algorithm-lists).
- An envelope must specify the kind of certificate (AC/PKC).
- Only when no signing mode is given will `assemble` write a stub (the certificate kind) instead of a credential. 
- `assemble` warns when the TBS serial number is not positive.
- The envelope may be built over several `certgen` runs.

What you see when you type `paccor assemble -h`:

{%
include-markdown "./_generated/cli-help/assemble.md"
%}

Example usage:

```bash
paccor assemble \
  --in example-envelope.json \
  --out example-cert.pem \
  --pem \
  --local-key TestCA.private.example.pem \
  --issuer-cert TestCA.cert.example.pem
```

## `paccor validate`

Validates a certificate against these groups of checks:

- signature verification against `--issuer-cert`
- platform-certificate validity status (informational by default)
- issuer trust path, when `--trust-anchor` is given
- revocation, when `--crl` is given
- certificate profile/specification checks
- component matching against expected JSON (`--components-json`)
- For a delta or rebase certificate, pass previous platform certificates with `--prev-pcert`  
- signature algorithms of the certificate and its trust path against the accepted lists (`--accept-sig-alg`, `--accept-hash-alg`; reported by default, enforced with `--algorithm-policy ENFORCED`; see [Accepted algorithm lists](signing-algorithms.md#accepted-algorithm-lists))

Each check prints its own result line, followed by an overall result. The command exits `0` only when signature and component validation both pass, along with any profile, trust-anchor, or CRL checks that ran. Leaving out `--components-json` is a failure:

```text
Component validation: FAILED (--components-json not provided)
```

To check a certificate without a components file, for example right after issuing it, pass `--skip-component-validation`. Components are then not checked, and the exit code reflects the remaining checks:

```text
Component validation: SKIPPED (user requested to bypass)
```

`--skip-component-validation` cannot be combined with `--components-json`.

### Validity windows and reference time

By default, `validate` reports the platform certificate's validity window but does not require
it to contain the evaluation time. This applies to both attribute certificates and public key
certificates. An expired platform certificate can therefore have a valid signature and an overall
`OK` result:

```text
Platform certificate validity: EXPIRED as of 2027-01-15T00:00:00Z (not enforced)
```

`--validity-policy POLICY` chooses how validity windows affect the result. Values are not case-sensitive.

| Policy | Platform certificate, signer, previous certificates and their signers | Certificates in a trust path |
|---|---|---|
| `INFORMATIONAL` (default) | reported, not enforced | must be valid |
| `ENFORCED` | must be valid | must be valid |
| `IGNORED` | reported, not enforced | not enforced |

`ENFORCED` requires validity windows for all certificates actually used: the current
platform certificate, its signer, previous platform certificates used to materialize the
configuration, and their signers. Intermediate CAs and the self-signed anchor in trust path
must also be valid. Unrelated expired files do not cause failure; previous entries before the
last rebase that are not used in materialization do not need to be valid. With
`--skip-component-validation`, previous platform certificates are not used or checked.
Enforced output ends in `(enforced)`.

`IGNORED` is for deployments whose policy accepts expired or not-yet-valid certificates. No
validity window is enforced anywhere, including the issuer paths of the current and previous
certificates. Validity is still reported, ending in `(not enforced)`.

The flag itself does not require trust anchors or CRLs, fetch missing evidence, or add revocation checks for
previous platform certificates. CRL freshness is not a validity window: it is checked whenever
`--crl` is supplied, under every policy. Unusable CRLs can be ignored when another usable CRL
supplies the required coverage.

`--enforce-validity` was added briefly in 2.0r18 and removed in 2.0r19. Use
`--validity-policy ENFORCED` instead to do the same thing.

`--reference-time TIMESTAMP` selects one evaluation instant shared by validity-window,
issuer-path, and CRL freshness checks, including issuer paths for previous certificates.
Its default is the current systemUTC time. It does **not** change `--validity-policy`.
Use an RFC 3339 (Internet Timestamp Format) timestamp with `Z` or a numeric offset,
such as `2027-01-15T00:00:00Z` or `2027-01-15T02:00:00+02:00`; fractional seconds are allowed.
Invalid input is a usage error. Output timestamps are normalized to UTC.

```bash
paccor validate \
  --x509v2AttrCert example-delta.pem \
  --issuer-cert TestCA.cert.example.pem \
  --prev-pcert example-base.pem \
  --components-json current-components.json \
  --reference-time 2027-01-15T00:00:00Z \
  --validity-policy ENFORCED
```

A strict chain must have overlapping validity windows at the chosen instant; an expired
base causes failure even when the current delta is valid. Historical evaluation is not
proof of historical validity: appropriate archived CRLs and trusted evidence of the
attestation time are still needed. The CRL checker is not a complete historical revocation
reconstruction engine.

### Java library validation

`PlatformCertificateValidationService` runs the same policy as `validate`, without CLI
argument parsing, status output, or exit codes. The CLI delegates to this service.
Library callers choose the validity policy with one `.validityPolicy(...)` setting:

```java
import java.io.File;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import paccor.cert.PlatformCertificate;
import paccor.validator.PlatformCertificateValidationService;
import paccor.validator.ValidationReport;
import paccor.validator.ValidityPolicy;

// signer is an X509CertificateHolder; previousFiles is a List<File>.
PlatformCertificateValidationService service = PlatformCertificateValidationService.builder()
        .issuerCertificate(signer)
        .componentsJson(new File("current-components.json"))
        .previousPlatformCertificates(previousFiles)
        .validityPolicy(ValidityPolicy.ENFORCED)
        .clock(Clock.fixed(Instant.parse("2027-01-15T00:00:00Z"), ZoneOffset.UTC))
        .build();

PlatformCertificate certificate = PlatformCertificate.load(new File("example-delta.pem"));
ValidationReport report = service.validate(certificate);
boolean accepted = report.ok();
```

An omitted clock defaults to `Clock.systemUTC()`; each invocation captures one instant and
shares it across all checks. Setting a clock does not change the validity policy. An omitted
policy is `INFORMATIONAL`. With `ENFORCED`, the service checks the current certificate and its
signer as well as participating previous certificates and their signers. Issuance defaults are
unchanged.

Signature and specification checks always run. A missing signer fails signature validation.
Components JSON is required unless `.skipComponentValidation(true)` is set; combining that
setting with a components file is an `IllegalArgumentException`. `validate` requires a
non-null, parsed `PlatformCertificate`.

Supply `.trustAnchors(certificates)` and `.crls(crls)` to enable the respective optional
checks. Nonempty lists automatically request those checks. To require a check even when
the supplied list is empty (for example, after input resolution finds no usable files),
use `.checkTrust(true)` or `.checkRevocation(true)`; the check will fail rather than silently
be omitted. Neither validity enforcement nor clock selection requires these inputs.
Previous-certificate revocation checks are not added.

For diagnostic details, call `service.validateDetailed(certificate)` **instead of**
`validate`. Its `Result` contains the same acceptance report plus `evaluationTime`,
`platformValidity`, optional `signerValidity`, specification details, and `trustChecked` /
`crlChecked` flags, and `algorithmFindings` (signature algorithms outside the accepted list, whether or not
`.algorithmPreferences(...)` enforces it; `ValidationReport.algorithmsOk()` is false only when it does). Unrequested trust/CRL checks have `true` acceptance terms in
`ValidationReport`; the flags distinguish them from checks that actually passed. Observed
validity statuses remain available even when enforcement is disabled. Failures of participating
previous certificates also affect component/materialization acceptance.

#### Inputs that are already in memory

Callers that receive certificates and component data from somewhere other than files, such as an attestation
service, can pass them directly:

```java
HardwareManifestJsonHelper manifest = HardwareManifestJsonHelper.fromJson(componentJsonText);
PlatformCertificateValidationService.Result result = PlatformCertificateValidationService.builder()
        .issuerCandidates(caCertificates)          // the signer is found among these
        .trustAnchors(caCertificates)
        .previousCertificates(previousPlatformCertificates)   // List<PlatformCertificate>
        .componentsManifest(manifest)
        .componentMatcher(ComponentMatcher.configure()
                .ignoredCategory(TCGObjectIdentifier.tcgTrCatComponentRevision)
                .ignorePcieVpd(true)
                .build())
        .build()
        .validateDetailed(PlatformCertificate.load(certificateBytes));
```

- `issuerCandidates` lists possible signers when the caller does not know which CA signed a certificate. An
  `issuerCertificate`, if given, is tried first. `Result.signer()` reports the one that verified. Candidates are
  also used to verify previous platform certificates.
- `componentsManifest` replaces `componentsJson`. Supplying both, or either with `skipComponentValidation`, is an
  `IllegalArgumentException`.
- `componentMatcher` takes precedence over `componentMatcherName`.
- `validityPolicy(ValidityPolicy.IGNORED)` accepts certificates and trust paths outside their validity windows, for
  callers whose policy accepts expired certificates.

`Result.issues()` lists every problem found across all checks. `Result.components()` holds the component outcome,
including the comparison (`ComponentValidationReport.match()` for unpaired components and `differences()` for
near misses) and the materialized platform configuration. `Result.trust()` holds the trust path and its rejection
reasons.

#### Certificate paths

`IssuerCertificateChecker` validates any X.509 chain, such as an EK or IDevID chain:

```java
TrustPathResult path = new IssuerCertificateChecker(clock).validateCertificate(ekCertificate, caCertificates);
```

`validateCertificate` finds the leaf's issuer among the supplied certificates and validates the path from it to a
self-signed anchor. It checks issuer names, signatures (including ML-DSA), basic constraints, key usage, and
certificate policies under the RFC 5280 defaults (initial policy anyPolicy, no explicit policy required).
Critical extensions that are not processed, such as policy constraints, reject the path. The leaf's own
extensions are left to the caller. `TrustPathResult.issues()` explains a rejection. Pass `false` as the second
constructor argument to accept certificates outside their validity windows.

Lower-level callers can still inject `Clock` into `IssuerCertificateChecker` and
`RevocationChecker`, or use `.clock(clock).validityPolicy(policy)` on
`ComponentValidationService` and `PreviousPlatformCertificateValidator` builders.
Those component/materialization services do **not** validate the current certificate's
signature or validity window; use the shared service for the complete acceptance policy.

Component matching pairs every hardware component with a certificate component. For a delta or rebase certificate, pass the earlier certificates in the chain with `--prev-pcert` (repeatable, globs allowed). The base and deltas are applied in order to produce the expected component list. Every delta component must carry a status. A `removed` or `modified` entry must identify a component from the earlier certificates.

Previous platform certificates must be signed by `--issuer-cert` or by a certificate given with `--trust-anchor`. `--trust-anchor` also accepts intermediate CA certificates. For example, when the base certificate comes from an OEM sub-CA and the delta from a different sub-CA, pass the OEM sub-CA certificate and the shared root with `--trust-anchor`.

- Use `--component-matcher RAW` only when you specifically need strict raw comparison rather than normalized matching. The default normalized matcher ignores case and extra whitespace in manufacturer and model, and treats values such as `Unknown` and `N/A` as empty. It also compares the IDs and register values of PCIe, Storage and SMBIOS components in one form, so a PCI vendor written by name matches its vendor ID; see [Registry Data](registry-data.md#matching). Accepted values are `NORMALIZED`, `DEFAULT`, `PCI_AWARE`, `RAW`, `STRICT`. Other values will report an error.
- A components file with an entry that cannot be read fails component validation. The error message should identify the failing entry.
- A `--crl` or `--trust-anchor` file that holds no CRL or certificate that paccor can read is a usage error. A glob that matches no file will fail.
- Use `--ignore-trait-category` to leave a trait category out of component matching, as if it were absent on both sides. Give the TCG constant name, such as `tcgTrCatComponentRevision`, or its dotted OID. It is repeatable. Component class, manufacturer, and model cannot be ignored, because they identify a component.
- Use `--ignore-pcie-vpd` when the collector cannot read PCIe Vital Product Data. The VPD segment of PCIe manufacturer (`VendorID:SubsysVendorID:VPD`), model (`DeviceID:SubsysID:VPD`), and serial (`Serial:VPD`) values is then left out of matching.
- Use `--allow-uncertified-components` to accept components the platform reports that the certificate does not list, such as a drive added after manufacture. Every certificate component must still be found on the platform. The extra components are logged, not reported as issues.

When components do not match, the warning lists each unmatched component. A reported component and a certificate component that share a class and either manufacturer and model, or serial number, are also shown side by side with the trait categories that differ:

```text
Closest certificate component to registry=2.23.133.18.3.3, class=00060001, manufacturer=Acme, model=DIMM-16G, serial=SN-A differs in tcgTrCatComponentRevision: expected [2.0], certificate [1.0]
```

What you see when you type `paccor validate -h`:

{%
include-markdown "./_generated/cli-help/validate.md"
%}

Example usage:

```bash
paccor validate \
  --x509v2AttrCert example-cert.pem \
  --issuer-cert TestCA.cert.example.pem \
  --components-json componentswithtraits.json
```

Validating a delta certificate against its base:

```bash
paccor validate \
  --x509v2AttrCert example-delta.pem \
  --issuer-cert TestCA.cert.example.pem \
  --prev-pcert example-cert.pem \
  --components-json current-components.json
```

## `paccor view`

Prints a compact summary of the certificate contents without validating against external inputs.

The output includes the certificate kind, certificate type, resolved spec version, holder or subject, issuer, serial, platform specification, platform facts, component count, and counts for previous certificates and cryptographic anchors.

Add `--list-components` to list each platform component. Its class and fields will be interpreted as its component class registry defines them. See [registry data](registry-data.md). A named value is followed by the value itself:

```text
  [6] TCG: Network Adapter > Ethernet Adapter (00090002)
      Manufacturer: Intel Corporation (8086)
      Model: I210 Gigabit Network Connection (157B)
      Revision: 03
      Ethernet MAC address: F4:4D:30:62:B6:D1 (F44D3062B6D1) | IEEE OUI: Elitegroup Computer Systems Co.,Ltd. (F44D30)
```

Add `--diagnose` to see how paccor read the file. It lists each DER object or PEM block found, which certificate was selected, every attribute and extension with its name, OID, and whether it decoded. If it couldn't be decoded, this will also report the decoding error. It also lists each subject alternative name entry and whether it is a platform field, the platform identifiers extracted, the specification check, and strings in TCG attributes or the subject alternative name that fall outside the specification's `SIZE (1..STRMAX)` bound (`1..URIMAX` for IA5String). The string bounds are informational only. paccor won't reject a value for its length, because values must match what the device reports. The diagnostics print even when the certificate cannot be read, which makes them useful for certificates from other tools:

```text
Diagnostics:
  Input: 1 block(s)
    #0 [CERTIFICATE] attribute certificate (label does not match content)
  Selected: AC, spec unknown, type unknown
  Attributes:
    tcgAtTcgPlatformSpecification (2.23.133.2.17): FAILED illegal object in getInstance: org.bouncycastle.asn1.DERUTF8String
    tcgAtTbbSecurityAssertions (2.23.133.2.19): decoded
  ...
```

When a file holds several PEM blocks, such as a platform certificate bundled with its CA certificate, paccor selects the attribute certificate, or else the public key certificate that carries platform certificate content. A certificate block whose label does not match its content (for example an attribute certificate labelled `CERTIFICATE`) is still read, with a warning.

What you see when you type `paccor view -h`:

{%
include-markdown "./_generated/cli-help/view.md"
%}

Example usage:

```bash
paccor view --certificate example-cert.pem
paccor view --certificate example-cert.pem --diagnose
paccor view --certificate example-cert.pem --list-components
```

### `paccor`

What you see when you type `paccor -h`:

{%
  include-markdown "./_generated/cli-help/root.md"
%}
