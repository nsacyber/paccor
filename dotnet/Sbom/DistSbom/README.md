paccor is a popular solution for creating the TCG Platform Certificate. The platform certificate enables traceability in the hardware supply chain of a computing device.

`paccor-dist-sbom` makes a signed CycloneDX SBOM for each release artifact. The SBOM records the artifact's digest, an inventory of its contents, and what they are made of: CycloneDX SBOMs inside the artifact are linked, and `.deps.json` files add their NuGet packages and dependency graph. It carries the elements of the 2026 SBOM minimum elements (author, producer, tool, lifecycle, license, identifiers, hashes, dependencies, and what is unknown).

```
paccor-dist-sbom generate --artifact build/distributions/paccor-2.0.zip --name paccor --version 2.0 \
    --supplier "NSA Cybersecurity Directorate" --license Apache-2.0 --purl pkg:github/nsacyber/paccor@2.0 \
    --first-party '**/bin/*' --first-party '**/lib/paccor-*.jar' --require-complete
dpkg-deb -x build/distributions/paccor_2.0_all.deb /tmp/deb
paccor-dist-sbom generate --artifact build/distributions/paccor_2.0_all.deb --contents /tmp/deb --name paccor \
    --version 2.0 --supplier "NSA Cybersecurity Directorate" --license Apache-2.0
paccor-dist-sbom generate --artifact publish/Tool --deps-json obj/Release/net10.0/linux-x64/Tool.deps.json \
    --name tool --version 1.0 --supplier "Example Corp" --license MIT
gpg --armor --detach-sign --digest-algo SHA512 build/distributions/paccor-2.0.zip.cdx.json
paccor-dist-sbom verify --artifact build/distributions/paccor-2.0.zip --trust path/to/trusted-keys
paccor-dist-sbom check --dir build/distributions
```

Zip-format archives (zip, jar, nupkg) are read directly; extract other packages and pass `--contents`. For a single-file executable, `--deps-json` gives the packages bundled in it; for a library's NuGet package, it gives the packages the library was built with. In a NuGet package, a project the `.deps.json` lists under a package ID that the `.nuspec` depends on is recorded as that package, read from its `.nupkg` beside the artifact when it is released alongside. Code that nothing describes has unknown provenance unless `--first-party` declares it the artifact's own, and `--require-complete` makes that an error. `check` fails when an artifact has no SBOM or no signature, so a release cannot go out with one missing. Verification uses the same code as the paccor hardware manifest plugin manager.
