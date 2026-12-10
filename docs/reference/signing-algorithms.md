# Signing Algorithms

Use this page to choose a signing profile first and then confirm the exact accepted values.

## Quick choices

Start with:

| If you need... | Choose... | Why |
| --- | --- | --- |
| broad compatibility and the simplest first run | `rsa-sha256` | It is the easiest profile to reason about and the default docs path. |
| a modern software-signing path without RSA | `ecdsa-p256-sha256` or `ed25519` | Good fit when your issuer material already matches one of those families. |
| a post-quantum example from the current docs set | `ml-dsa-65` | This is the profile used in the v2.1 PKC walkthrough. |
| hardware-backed or centralized signing | keep the profile in the envelope and choose PKCS#11 or remote signing at `assemble` time | The signing mode does not replace the algorithm choice. |

If you already have an issuer certificate and want paccor to follow it, omit `--sig-alg` and let `certgen` infer the algorithm.

## Decision guide

1. Pick the certificate family and tutorial flow you need.
2. Decide whether the signer is a local key, PKCS#11 token, remote service, or detached-signature producer.
3. Choose `--sig-alg` (and `--hash-alg` for a scheme) only when you want to force the algorithm instead of inferring it from the issuer certificate.
4. Make sure the signing system actually has a key for that algorithm.

## What changes at `assemble` time

`certgen` decides the signature algorithm and writes it into the envelope. `assemble` then uses that algorithm with one signing mode:

| Signing mode | What you provide | What must match |
| --- | --- | --- |
| Local key | `--local-key` | The key file must match the envelope algorithm. |
| PKCS#11 | `--pkcs11-module` plus token/key selection | The token must expose a compatible key and signing mechanism. |
| Remote signer | `--remote-url` | The remote service must accept the envelope algorithm OID and return a compatible signature. |
| Detached signature | `--signature` | The external signer must already have used the envelope algorithm. |

## Recommended docs paths

| Scenario | Recommended profile | Recommended tutorial |
| --- | --- | --- |
| first end-to-end AC flow | `rsa-sha256` | [v2.1 Attribute Certificate](../tutorials/paccor/v2.1-attribute-certificate.md) |
| legacy interoperability | `rsa-sha256` | [v1.1 Attribute Certificate](../tutorials/paccor/v1.1-attribute-certificate.md) |
| modern PKC example | `ml-dsa-65` | [v2.1 Public Key Certificate](../tutorials/paccor/v2.1-public-key-certificate.md) |
| detached ECDSA signing | `ecdsa-p256-sha256` or `ecdsa-p384-sha384` | [Signing Modes](../tutorials/signing-options.md) |

## `certgen --sig-alg` profile IDs

These are the profile IDs `paccor certgen --sig-alg` (earlier `--sig-profile`) accepts, besides the other forms in
[Naming an algorithm](#naming-an-algorithm).

| Profile ID | Family | Notes |
| --- | --- | --- |
| `ecdsa-p256-sha256` | ECDSA | P-256 with SHA-256 |
| `ecdsa-p384-sha384` | ECDSA | P-384 with SHA-384 |
| `ecdsa-p521-sha512` | ECDSA | P-521 with SHA-512 |
| `ed25519` | EdDSA | Pure Ed25519 |
| `rsa-pss-sha256-32` | RSA-PSS | SHA-256, salt length 32 |
| `rsa-pss-sha384-48` | RSA-PSS | SHA-384, salt length 48 |
| `rsa-pss-sha512-64` | RSA-PSS | SHA-512, salt length 64 |
| `rsa-sha256` | RSA PKCS#1 v1.5 | SHA-256 |
| `rsa-sha384` | RSA PKCS#1 v1.5 | SHA-384 |
| `rsa-sha512` | RSA PKCS#1 v1.5 | SHA-512 |
| `ml-dsa-44` | ML-DSA | Post-quantum |
| `ml-dsa-65` | ML-DSA | Post-quantum |
| `ml-dsa-87` | ML-DSA | Post-quantum |

## AlgorithmIdentifier support

When an envelope or certificate already carries an `AlgorithmIdentifier`, paccor’s signing and verification layer recognizes these families:

| Family | Supported identifiers |
| --- | --- |
| ECDSA | `ecdsa-with-SHA1`, `ecdsa-with-SHA256`, `ecdsa-with-SHA384`, `ecdsa-with-SHA512` (parameters absent, RFC 5758) |
| RSA PKCS#1 v1.5 | `sha1WithRSAEncryption`, `sha256WithRSAEncryption`, `sha384WithRSAEncryption`, `sha512WithRSAEncryption` (NULL parameters, RFC 4055) |
| RSA-PSS | `id-RSASSA-PSS` with parameters carried in the algorithm identifier |
| EdDSA | `Ed25519` (parameters absent, RFC 8410) |
| ML-DSA | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (parameters absent, RFC 9881) |
| ML-DSA pre-hash mapping | `ML-DSA-44-with-SHA512`, `ML-DSA-65-with-SHA512`, `ML-DSA-87-with-SHA512` are recognized in algorithm-name mapping paths |

## Naming an algorithm

`certgen --sig-alg` (earlier name `--sig-profile`, still accepted) chooses the signature algorithm and `--hash-alg` the
hash. The accepted lists (below) use the same forms. Each value is one of:

| Form | Examples | Notes |
| --- | --- | --- |
| A profile ID | `ecdsa-p384-sha384`, `rsa-pss-sha256-32`, `ml-dsa-65` | The `--sig-alg` values above. |
| A JOSE/COSE algorithm name | `ES384`, `PS256`, `RS256`, `Ed25519`, `ML-DSA-65`, `RS1` | From the IANA JOSE and COSE algorithm registries. `ES384` is ECDSA with P-384 and SHA-384; `PS256` is RSASSA-PSS with SHA-256 and a 32-byte salt. |
| A Java Security Standard Algorithm Name | `SHA384withECDSA`, `SHA256withRSA`, `SHA-384`, `SHA3-512` | `RSASSA-PSS`, `ML-DSA` and `EdDSA` name a scheme (see below). For HashML-DSA, the BouncyCastle name `ML-DSA-65-with-SHA512`. |
| An IANA hash textual name | `sha-256`, `sha-384` | Names are matched without regard to case, so these equal `SHA-256`, `SHA-384`. |
| A dotted OID | `1.2.840.10045.4.3.3` | The RSASSA-PSS OID alone names the scheme. |
| An `AlgorithmId` | `'{"registry": "TPM_ALG_ID", "value": 24}'` | The `AlgorithmId` message HIRS exchanges, in its protobuf JSON form. `registry` is `TPM_ALG_ID`, `COSE` or `TCG_DICE` (or 1, 2, 3); `value` is a number or a decimal/`0x` string. |

A **scheme** names the signature method without a hash or parameter set:

- TPM_ALG_ID always does: `TPM_ALG_ECDSA` (24), `TPM_ALG_RSASSA` (20), `TPM_ALG_RSAPSS` (22) and `TPM_ALG_HASH_MLDSA`
  (162) take the hash from `--hash-alg`, as `SignatureChallenge` carries a signature and a hash algorithm separately.
  `TPM_ALG_MLDSA` (161) needs no hash.
- `RSASSA-PSS` (and its OID) take the hash from `--hash-alg`; the salt is as long as the hash.
- `ML-DSA` and `EdDSA` leave the parameter set to the issuer key.

Without `--hash-alg`, a scheme that needs a hash takes the issuer key's default within that scheme (for ECDSA, the hash
that matches the curve). With a complete algorithm such as `ES384`, `--hash-alg` must agree with it.

## How paccor chooses an algorithm

`certgen` resolves the signing algorithm in this order:

1. `--sig-alg`, if provided, with `--hash-alg` for a scheme. It must be in the accepted lists.
2. Otherwise `--hash-alg` alone, with `--issuer-cert`: the issuer key's default scheme with that hash, for example
   `--hash-alg SHA-384` with an RSA issuer gives `RS384`.
3. Otherwise, with `--issuer-cert`: the default for the issuer's **key**. RSA keys get `RS256`, ECDSA keys get the hash
   that matches the curve (`ES256`, `ES384`, `ES512`), RSASSA-PSS keys get the parameters the key carries, and Ed25519
   and ML-DSA keys get their own algorithm. If that default is not accepted, paccor takes the highest-priority accepted
   algorithm the key can use.
4. Otherwise, the algorithm already recorded in the envelope passed with `--in`. It must be accepted.

With `--issuer-cert`, the algorithm must suit the issuer's key, or `certgen` stops with an error:

- the key type must fit (an RSA algorithm needs an RSA key);
- an ML-DSA key has one parameter set (`ML-DSA-65` for an ML-DSA-65 key);
- an ECDSA algorithm is for one curve, and the hash follows it (`ES384` needs a P-384 key);
- an RSASSA-PSS key that restricts its parameters (RFC 4055) allows only those, with at least its salt length.

For most users, inference from the issuer certificate is the safest default because it avoids choosing an algorithm
that the signer cannot actually satisfy.

## Accepted algorithm lists

`certgen`, `assemble` and `validate` take an ordered list of accepted signature algorithms and one of accepted hash
algorithms, as `SignatureChallenge` separates them. Position is priority (used when paccor chooses an algorithm);
membership is acceptance.

| Option | Meaning |
| --- | --- |
| `--accept-sig-alg ALG[,ALG...]` | Accepted signature algorithms, highest priority first. Comma separated or repeated. A scheme is combined with each accepted hash. |
| `--accept-hash-alg HASH[,HASH...]` | Accepted hash algorithms, highest priority first. |
| `--algorithm-policy POLICY` | `ENFORCED` rejects an algorithm outside the lists, `INFORMATIONAL` reports it, `IGNORED` does not consult them. |

A signature algorithm is accepted when it is in the signature list and, if it uses a hash, that hash is in the hash list.
To accept SHA-1 deliberately, list both, for example `--accept-sig-alg RS1 --accept-hash-alg SHA-1`.

Defaults: `certgen` and `assemble` use `ENFORCED`, so paccor does not create certificates with algorithms outside the
lists; `validate` uses `INFORMATIONAL`, so existing certificates are reported (`Algorithm check: NOT ACCEPTED (not
enforced)`) rather than failed. With `validate --algorithm-policy ENFORCED`, the platform certificate's signature
algorithm and the signature algorithms of the certificates in its trust path must be accepted (a link rejected for its
algorithm also fails the algorithm check); a trust anchor's own self-signature is not checked, because nothing relies
on it. Previous platform certificates used in materialization are checked the same way.

The default lists have no SHA-1:

```
signatures: ML-DSA-87, ML-DSA-65, ML-DSA-44, ML-DSA-87-with-SHA512, ML-DSA-65-with-SHA512, ML-DSA-44-with-SHA512,
            ES512, ES384, ES256, Ed25519, PS512, PS384, PS256, RS512, RS384, RS256
hashes:     SHA-384, SHA-512, SHA3-384, SHA3-512, SHA-256, SHA3-256
```

Registry values resolve to the X.509 `AlgorithmIdentifier` that certificates carry:

| Registry | Values |
| --- | --- |
| `TPM_ALG_ID` | Hashes: SHA1 `0x0004`, SHA256 `0x000B`, SHA384 `0x000C`, SHA512 `0x000D`, SHA3_256 `0x0027`, SHA3_384 `0x0028`, SHA3_512 `0x0029`. Schemes: RSASSA `0x0014`, RSAPSS `0x0016`, ECDSA `0x0018`, HASH_MLDSA `0x00A2` (with a hash), MLDSA `0x00A1` (the key holds the parameter set). |
| `COSE` | ES256 `-7`/ESP256 `-9`, ES384 `-35`/ESP384 `-51`, ES512 `-36`/ESP512 `-52`; EdDSA `-8` and Ed25519 `-19` (Ed25519 only); PS256 `-37`, PS384 `-38`, PS512 `-39`; RS256 `-257`, RS384 `-258`, RS512 `-259`, RS1 `-65535`; ML-DSA-44 `-48`, ML-DSA-65 `-49`, ML-DSA-87 `-50`; SHA-1 `-14`, SHA-256 `-16`, SHA-384 `-43`, SHA-512 `-44`. |
| `TCG_DICE` | Not resolved yet. |

An entry paccor cannot resolve is skipped with a warning, because it can never match anything; a list in which no entry
resolves is an error. Library callers use the same forms: an `AlgorithmReference` (`AlgorithmReference.parse(text)`
or JSON, where an entry is a name string or an `AlgorithmId` object), `AlgorithmPreferences.of(signatures, hashes,
policy)` for the lists, and `CertGenRequest.signatureAlgorithm(...)`/`hashAlgorithm(...)` or
`SignatureProfiles.choose(...)` for the choice.

## Detached signature encodings

`paccor assemble --signature` accepts Base64 signature bytes plus a declared encoding:

| Encoding | Meaning | When to use it |
| --- | --- | --- |
| `DER` | ASN.1 DER signature bytes | Default for most detached signatures |
| `P1363` | Raw `r || s` format | Mainly for detached ECDSA signatures that were produced in IEEE P1363 form |

If you use `P1363`, paccor converts the signature to DER before assembly.

## Key-format support for local signing

`paccor assemble --local-key` supports:

- PKCS#8 PEM or DER private keys
- PKCS#1 RSA private keys
- PKCS#12 files such as `.p12`, `.pfx`, or `.pkcs12`

For PKCS#12, provide the password with `--local-key-password` or `--local-key-password-file`.

## Reference notes

- `rsa-sha256` is the baseline profile in the compatibility-oriented AC walkthroughs.
- `ml-dsa-65` is the profile used in the v2.1 PKC tutorial.
- `ecdsa-p256-sha256` and `ed25519` are useful software-signing options when your issuer material already matches them.
