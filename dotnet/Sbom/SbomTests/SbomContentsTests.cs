using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using DirectorySbom;
using Org.BouncyCastle.Bcpg;
using Org.BouncyCastle.Bcpg.OpenPgp;
using SbomTestSupport;

namespace SbomTests {
    /// <summary>
    /// What an SBOM records beyond the file inventory, for the SBOM minimum elements: the NuGet packages a .deps.json
    /// names, linked SBOMs, code of unknown provenance, SBOM versions, symbolic links of packages, and the signing key
    /// requirements.
    /// </summary>
    [NonParallelizable]
    public class SbomContentsTests {
        private const string Supplier = "paccor tests";
        private string root = "";
        private string trust = "";
        private PgpTestKeys keys = null!;

        [OneTimeSetUp]
        public void Keys() {
            keys = PgpTestKeys.Create();
        }

        [SetUp]
        public void SetUp() {
            root = Directory.CreateTempSubdirectory("paccor-sbom-contents-tests-").FullName;
            trust = Directory.CreateDirectory(Path.Combine(root, "trust")).FullName;
            keys.WritePublicKey(Path.Combine(trust, "release.asc"));
        }

        [TearDown]
        public void TearDown() {
            Directory.Delete(root, recursive: true);
        }

        private static string Sha384(string content) => Convert.ToHexStringLower(SHA384.HashData(Encoding.UTF8.GetBytes(content)));

        private string Write(string relative, string content) {
            string path = Path.Combine(root, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, content);
            return path;
        }

        private string Zip(string name, params (string Path, string Content)[] entries) {
            string path = Path.Combine(root, name);
            using ZipArchive zip = ZipFile.Open(path, ZipArchiveMode.Create);
            foreach ((string entryPath, string content) in entries) {
                using StreamWriter writer = new(zip.CreateEntry(entryPath).Open());
                writer.Write(content);
            }
            return path;
        }

        /// <summary>A minimal CycloneDX SBOM of an application with one library, as a build tool writes it.</summary>
        private static string RuntimeSbom(string serial, params (string Name, string Content)[] libraries) {
            JsonArray components = [.. libraries.Select(library => (JsonNode)new JsonObject {
                ["type"] = "library",
                ["name"] = library.Name,
                ["version"] = "1.0",
                ["hashes"] = new JsonArray(new JsonObject { ["alg"] = "SHA-384", ["content"] = Sha384(library.Content) })
            })];
            return new JsonObject {
                ["bomFormat"] = "CycloneDX",
                ["specVersion"] = "1.6",
                ["serialNumber"] = "urn:uuid:" + serial,
                ["version"] = 1,
                ["metadata"] = new JsonObject {
                    ["manufacturer"] = new JsonObject { ["name"] = "Example Org" },
                    ["component"] = new JsonObject {
                        ["type"] = "application", ["name"] = "app", ["version"] = "1.0", ["purl"] = "pkg:maven/org.example/app@1.0",
                        ["licenses"] = new JsonArray(new JsonObject { ["license"] = new JsonObject { ["id"] = "Apache-2.0" } })
                    }
                },
                ["components"] = components
            }.ToJsonString();
        }

        private const string DepsJson = """
            {
              "runtimeTarget": { "name": ".NETCoreApp,Version=v10.0" },
              "targets": {
                ".NETCoreApp,Version=v10.0": {
                  "Plugin/1.0.0": { "dependencies": { "Lib.A": "1.2.3", "Own.Project": "1.0.0" }, "runtime": { "Plugin.dll": {} } },
                  "Own.Project/1.0.0": { "runtime": { "Own.Project.dll": {} } },
                  "Lib.A/1.2.3": { "dependencies": { "Lib.B": "2.0.0" }, "runtime": { "lib/net8.0/Lib.A.dll": { "localPath": "Lib.A.dll" } } },
                  "Lib.B/2.0.0": { "runtime": { "lib/net8.0/Lib.B.dll": {} } }
                }
              },
              "libraries": {
                "Plugin/1.0.0": { "type": "project" },
                "Own.Project/1.0.0": { "type": "project" },
                "Lib.A/1.2.3": { "type": "package", "sha512": "sha512-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==", "path": "lib.a/1.2.3" },
                "Lib.B/2.0.0": { "type": "package", "sha512": "", "path": "lib.b/2.0.0" }
              }
            }
            """;

        private string NuGetFolder() {
            Write("nuget/lib.a/1.2.3/lib.a.nuspec", """
                <?xml version="1.0" encoding="utf-8"?>
                <package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
                  <metadata><id>Lib.A</id><version>1.2.3</version><authors>Example Org</authors><license type="expression">MIT</license></metadata>
                </package>
                """);
            return Path.Combine(root, "nuget");
        }

        [Test]
        public void PackageDigestComesFromThePackagesFolderWhenTheDepsJsonHasNone() {
            // Runtime packs, and packages restored without a lock file entry, have an empty "sha512" in the .deps.json.
            // NuGet writes the package's SHA-512 (base64) beside it when it extracts it into the global packages folder.
            string bundle = Path.Combine(root, "bundle");
            Write("bundle/Plugin.deps.json", DepsJson);
            Write("bundle/Plugin.dll", "plugin");
            Write("bundle/Own.Project.dll", "own");
            Write("bundle/Lib.A.dll", "a");
            Write("bundle/Lib.B.dll", "b");
            string packages = NuGetFolder();
            Write("nuget/lib.b/2.0.0/lib.b.2.0.0.nupkg.sha512", Convert.ToBase64String(Enumerable.Range(0, 64).Select(i => (byte)(63 - i)).ToArray()));

            DirectorySbomDocument sbom = SbomGenerator.Generate(bundle, new SbomMetadata("plugin", "1.0.0", Supplier, "pkg:nuget/plugin@1.0.0") {
                License = "Apache-2.0", NuGetPackages = packages, HashedFile = "Plugin.dll"
            });

            SbomComponent b = sbom.Components.Single(c => c.Name == "Lib.B");
            Assert.Multiple(() => {
                Assert.That(b.Hashes[DigestAlgorithms.Sha512], Does.StartWith("3f3e3d3c"));
                Assert.That(b.Unknown, Is.EqualTo(new[] { "producer", "license" }));
            });
        }

        [Test]
        public void DepsJsonPackagesBecomeComponentsWithProducerLicenseHashAndGraph() {
            string bundle = Path.Combine(root, "bundle");
            Write("bundle/Plugin.deps.json", DepsJson);
            Write("bundle/Plugin.dll", "plugin");
            Write("bundle/Own.Project.dll", "own");
            Write("bundle/Lib.A.dll", "a");
            Write("bundle/Lib.B.dll", "b");

            DirectorySbomDocument sbom = SbomGenerator.Generate(bundle, new SbomMetadata("plugin", "1.0.0", Supplier, "pkg:nuget/plugin@1.0.0") {
                License = "Apache-2.0", NuGetPackages = NuGetFolder(), HashedFile = "Plugin.dll"
            });

            SbomComponent a = sbom.Components.Single(c => c.Name == "Lib.A");
            SbomComponent b = sbom.Components.Single(c => c.Name == "Lib.B");
            Assert.Multiple(() => {
                Assert.That(sbom.Author, Is.EqualTo(Supplier));
                Assert.That(sbom.Producer, Is.EqualTo(Supplier));
                Assert.That(sbom.Tool?.Name, Is.EqualTo("paccor.DirectorySbom"));
                Assert.That(sbom.Lifecycle, Is.EqualTo("post-build"));
                Assert.That(sbom.Licenses, Is.EqualTo(new[] { SbomLicense.Spdx("Apache-2.0") }));
                Assert.That(sbom.ComponentHashes[DigestAlgorithms.Sha384], Is.EqualTo(Sha384("plugin")), "the entry assembly's digest is the plugin's");
                Assert.That(sbom.Unknown, Is.Empty);

                Assert.That(a.Purl, Is.EqualTo("pkg:nuget/Lib.A@1.2.3"));
                Assert.That(a.Producer, Is.EqualTo("Example Org"));
                Assert.That(a.Licenses, Is.EqualTo(new[] { SbomLicense.Spdx("MIT") }));
                Assert.That(a.Hashes[DigestAlgorithms.Sha512], Does.StartWith("000102030405"));
                Assert.That(a.FilePaths, Is.EqualTo(new[] { "Lib.A.dll" }));
                Assert.That(a.DependsOn, Is.EqualTo(new[] { b.BomRef }));
                Assert.That(b.Hashes, Is.Empty);
                Assert.That(b.Unknown, Is.EqualTo(new[] { "hash", "producer", "license" }), "no digest or .nuspec: unknown, not omitted silently");
                Assert.That(b.FilePaths, Is.EqualTo(new[] { "Lib.B.dll" }));

                Assert.That(sbom.DependsOn, Is.EqualTo(new[] { a.BomRef }), "projects built with the plugin are part of it");
                Assert.That(sbom.DependencyCompleteness, Is.EqualTo("complete"));
                Assert.That(sbom.InventoryCompleteness, Is.EqualTo("complete"));
                Assert.That(sbom.Files.Select(f => f.Path), Has.Member("Own.Project.dll"));
            });

            byte[] json = sbom.ToJson();
            Assert.That(DirectorySbomDocument.Parse(json).ToJson(), Is.EqualTo(json), "everything written is read back");
        }

        [Test]
        public void LinkedSbomDescribesItsDirectoryAndCodeNothingDescribesIsReported() {
            string artifact = Zip("app-1.0.zip",
                ("lib/runtime.cdx.json", RuntimeSbom("11111111-1111-1111-1111-111111111111", ("dep", "dep-jar"))),
                ("lib/dep.jar", "dep-jar"), ("lib/app.jar", "app-jar"), ("bin/run.sh", "#!/bin/sh"), ("README.md", "read me"));
            string sbomPath = ArtifactSbom.SbomPathFor(artifact);
            string[] generate = ["generate", "--artifact", artifact, "--name", "app", "--version", "1.0", "--supplier", Supplier,
                                 "--license", "Apache-2.0", "--purl", "pkg:generic/app@1.0"];

            Assert.That(DistSbom.Program.Main([.. generate, "--require-complete"]), Is.EqualTo(2), "app.jar and run.sh are described by nothing");
            Assert.That(File.Exists(sbomPath), Is.False, "nothing is written when coverage fails");

            Assert.That(DistSbom.Program.Main(generate), Is.EqualTo(0));
            DirectorySbomDocument partial = DirectorySbomDocument.Parse(File.ReadAllBytes(sbomPath));
            Assert.Multiple(() => {
                Assert.That(partial.Files.Where(f => f.Unknown.Contains("producer")).Select(f => f.Path), Is.EqualTo(new[] { "bin/run.sh", "lib/app.jar" }));
                Assert.That(partial.DependencyCompleteness, Is.EqualTo("incomplete"));
            });

            File.Delete(sbomPath);
            Assert.That(DistSbom.Program.Main([.. generate, "--first-party", "lib/app.jar", "--first-party", "bin/*", "--require-complete"]), Is.EqualTo(0));
            DirectorySbomDocument sbom = DirectorySbomDocument.Parse(File.ReadAllBytes(sbomPath));
            SbomComponent linked = sbom.Components.Single();
            Assert.Multiple(() => {
                Assert.That(sbom.DependencyCompleteness, Is.EqualTo("complete"));
                Assert.That(sbom.Files.Where(f => f.Unknown.Count > 0), Is.Empty);
                Assert.That(sbom.Properties[SbomProperties.FirstParty], Is.EqualTo("lib/app.jar,bin/*"));
                Assert.That(linked.Name, Is.EqualTo("app"));
                Assert.That(linked.Producer, Is.EqualTo("Example Org"));
                Assert.That(linked.Licenses, Is.EqualTo(new[] { SbomLicense.Spdx("Apache-2.0") }));
                Assert.That(linked.Link?.Path, Is.EqualTo("lib/runtime.cdx.json"));
                Assert.That(linked.Link?.BomLink, Is.EqualTo("urn:cdx:11111111-1111-1111-1111-111111111111/1"));
                Assert.That(linked.FilePaths, Is.EquivalentTo(new[] { "lib/app.jar", "lib/dep.jar", "lib/runtime.cdx.json" }));
                Assert.That(sbom.DependsOn, Is.EqualTo(new[] { linked.BomRef }));
            });

            File.WriteAllBytes(sbomPath + DirectoryVerifier.SignatureSuffix, keys.SignDetached(File.ReadAllBytes(sbomPath)));
            DirectoryVerification verified = ArtifactSbom.Verify(artifact, OpenPgpTrustStore.Load(trust));
            Assert.That(verified.Ok, Is.True, string.Join(" ", verified.Failures));

            // A link naming a different SBOM than the one shipped is refused, even when the SBOM is signed.
            File.WriteAllText(sbomPath, File.ReadAllText(sbomPath).Replace("urn:cdx:11111111-1111-1111-1111-111111111111/1",
                "urn:cdx:22222222-2222-2222-2222-222222222222/1"));
            File.WriteAllBytes(sbomPath + DirectoryVerifier.SignatureSuffix, keys.SignDetached(File.ReadAllBytes(sbomPath)));
            Assert.That(ArtifactSbom.Verify(artifact, OpenPgpTrustStore.Load(trust)).Failures, Has.Some.Contains("names urn:cdx:2222"));
        }

        [Test]
        public void SbomNamedAfterAFileDescribesThatFileOnly() {
            string tool = Write("tools/Cli", "single-file executable");
            JsonObject toolSbom = (JsonObject)JsonNode.Parse(RuntimeSbom("33333333-3333-3333-3333-333333333333"))!;
            toolSbom["metadata"]!["component"]!["hashes"] = new JsonArray(new JsonObject { ["alg"] = "SHA-384", ["content"] = Sha384("single-file executable") });
            string artifact = Zip("tools.zip", ("tools/Cli", File.ReadAllText(tool)), ("tools/Cli.cdx.json", toolSbom.ToJsonString()),
                ("tools/Other.dll", "other"));

            Assert.That(DistSbom.Program.Main(["generate", "--artifact", artifact, "--name", "tools", "--version", "1", "--supplier", Supplier]), Is.EqualTo(0));
            DirectorySbomDocument sbom = DirectorySbomDocument.Parse(File.ReadAllBytes(ArtifactSbom.SbomPathFor(artifact)));
            Assert.Multiple(() => {
                Assert.That(sbom.Components.Single().FilePaths, Is.EquivalentTo(new[] { "tools/Cli", "tools/Cli.cdx.json" }));
                Assert.That(sbom.Files.Single(f => f.Path == "tools/Other.dll").Unknown, Is.EqualTo(new[] { "producer" }),
                    "Cli.cdx.json describes Cli, not its directory");
            });
        }

        [Test]
        public void LinkedSbomThatDisagreesWithAFileStopsGeneration() {
            string bundle = JsonNode.Parse(RuntimeSbom("44444444-4444-4444-4444-444444444444"))!.ToJsonString();
            JsonObject listing = (JsonObject)JsonNode.Parse(bundle)!;
            listing["components"] = new JsonArray(new JsonObject {
                ["type"] = "file", ["name"] = "Plugin.dll",
                ["hashes"] = new JsonArray(new JsonObject { ["alg"] = "SHA-384", ["content"] = Sha384("what was signed") })
            });
            string artifact = Zip("plugin.nupkg", ("content/plugin/x/plugin.cdx.json", listing.ToJsonString()), ("content/plugin/x/Plugin.dll", "changed"));
            Assert.That(DistSbom.Program.Main(["generate", "--artifact", artifact, "--name", "x", "--version", "1", "--supplier", Supplier]), Is.EqualTo(2));
        }

        private static string LibraryNuspec(string id, string version, string dependencies) => $"""
            <?xml version="1.0" encoding="utf-8"?>
            <package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
              <metadata>
                <id>{id}</id><version>{version}</version><authors>Example Org</authors><license type="expression">MIT</license>
                <dependencies><group targetFramework="net10.0">{dependencies}</group></dependencies>
              </metadata>
            </package>
            """;

        [Test]
        public void ProjectShippedAsItsOwnPackageIsADependencyOfALibraryPackage() {
            // A library built with a project reference: its .deps.json lists the referenced project under its package ID,
            // and pack turns the reference into a dependency on that package, which is released alongside.
            string deps = Write("build/Lib.deps.json", """
                {
                  "runtimeTarget": { "name": ".NETCoreApp,Version=v10.0" },
                  "targets": {
                    ".NETCoreApp,Version=v10.0": {
                      "Lib/1.0.0": { "dependencies": { "Other.Package": "2.0.0", "Lib.A": "1.2.3" }, "runtime": { "Lib.dll": {} } },
                      "Other.Package/2.0.0": { "dependencies": { "Lib.B": "2.0.0" }, "runtime": { "Other.dll": {} } },
                      "Lib.A/1.2.3": { "runtime": { "lib/net8.0/Lib.A.dll": {} } },
                      "Lib.B/2.0.0": { "runtime": { "lib/net8.0/Lib.B.dll": {} } }
                    }
                  },
                  "libraries": {
                    "Lib/1.0.0": { "type": "project" },
                    "Other.Package/2.0.0": { "type": "project" },
                    "Lib.A/1.2.3": { "type": "package", "sha512": "sha512-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==", "path": "lib.a/1.2.3" },
                    "Lib.B/2.0.0": { "type": "package", "sha512": "", "path": "lib.b/2.0.0" }
                  }
                }
                """);
            Directory.CreateDirectory(Path.Combine(root, "out"));
            Directory.CreateDirectory(Path.Combine(root, "alone"));
            string other = Zip("out/Other.Package.2.0.0.nupkg",
                ("Other.Package.nuspec", LibraryNuspec("Other.Package", "2.0.0", """<dependency id="Lib.B" version="2.0.0" />""")),
                ("lib/net10.0/Other.dll", "other"));
            string libNuspec = LibraryNuspec("Lib", "1.0.0", """<dependency id="Other.Package" version="2.0.0" /><dependency id="Lib.A" version="1.2.3" />""");
            string package = Zip("out/Lib.1.0.0.nupkg", ("Lib.nuspec", libNuspec), ("lib/net10.0/Lib.dll", "lib"));
            // The same library, had it bundled the project instead of depending on its package.
            string bundled = Zip("alone/Lib.1.0.0.nupkg",
                ("Lib.nuspec", LibraryNuspec("Lib", "1.0.0", """<dependency id="Lib.A" version="1.2.3" />""")), ("lib/net10.0/Lib.dll", "lib"));
            SbomMetadata metadata = new("Lib", "1.0.0", Supplier, "pkg:nuget/Lib@1.0.0") {
                License = "Apache-2.0", FirstParty = ["lib/**/Lib.dll"], NuGetPackages = NuGetFolder()
            };

            DirectorySbomDocument sbom = ArtifactSbom.Generate(package, metadata, depsJson: deps);
            DirectorySbomDocument alone = ArtifactSbom.Generate(bundled, metadata, depsJson: deps);

            SbomComponent separate = sbom.Components.Single(c => c.Name == "Other.Package");
            SbomComponent a = sbom.Components.Single(c => c.Name == "Lib.A");
            SbomComponent b = sbom.Components.Single(c => c.Name == "Lib.B");
            Assert.Multiple(() => {
                Assert.That(separate.Purl, Is.EqualTo("pkg:nuget/Other.Package@2.0.0"));
                Assert.That(separate.Producer, Is.EqualTo("Example Org"), "from the .nuspec of the package released alongside");
                Assert.That(separate.Licenses, Is.EqualTo(new[] { SbomLicense.Spdx("MIT") }));
                Assert.That(separate.Hashes[DigestAlgorithms.Sha512], Is.EqualTo(Convert.ToHexStringLower(SHA512.HashData(File.ReadAllBytes(other)))));
                Assert.That(separate.Unknown, Is.Empty);
                Assert.That(separate.DependsOn, Is.EqualTo(new[] { b.BomRef }));
                Assert.That(sbom.DependsOn, Is.EquivalentTo(new[] { separate.BomRef, a.BomRef }));
                Assert.That(sbom.DependencyCompleteness, Is.EqualTo("complete"));

                Assert.That(alone.Components.Select(c => c.Name), Has.No.Member("Other.Package"), "a project the package does not depend on is part of it");
                Assert.That(alone.DependsOn, Is.EquivalentTo(new[] { alone.Components.Single(c => c.Name == "Lib.A").BomRef,
                                                                      alone.Components.Single(c => c.Name == "Lib.B").BomRef }));
            });
        }

        [Test]
        public void DepsJsonOfASingleFileExecutableGivesItsPackages() {
            string executable = Write("publish/Cli", "bundled");
            string deps = Write("obj/Plugin.deps.json", DepsJson);
            Assert.That(DistSbom.Program.Main(["generate", "--artifact", executable, "--name", "cli", "--version", "1", "--supplier", Supplier,
                "--deps-json", deps, "--nuget-packages", NuGetFolder(), "--require-complete"]), Is.EqualTo(0));
            DirectorySbomDocument sbom = DirectorySbomDocument.Parse(File.ReadAllBytes(ArtifactSbom.SbomPathFor(executable)));
            Assert.Multiple(() => {
                Assert.That(sbom.Files, Is.Empty, "the .deps.json is read, not inventoried");
                Assert.That(sbom.Components.Select(c => c.Name), Is.EquivalentTo(new[] { "Lib.A", "Lib.B" }));
                Assert.That(sbom.ComponentHashes[DigestAlgorithms.Sha384], Is.EqualTo(Sha384("bundled")));
            });
        }

        [Test]
        public void RegeneratingForTheSameArtifactMakesTheNextVersion() {
            string artifact = Zip("app.zip", ("README.md", "one"));
            string sbomPath = ArtifactSbom.SbomPathFor(artifact);
            string[] generate = ["generate", "--artifact", artifact, "--name", "app", "--version", "1.0", "--supplier", Supplier];

            Assert.That(DistSbom.Program.Main(generate), Is.EqualTo(0));
            DirectorySbomDocument first = DirectorySbomDocument.Parse(File.ReadAllBytes(sbomPath));
            Assert.That(DistSbom.Program.Main([.. generate, "--license", "Apache-2.0"]), Is.EqualTo(0));
            DirectorySbomDocument revised = DirectorySbomDocument.Parse(File.ReadAllBytes(sbomPath));
            Assert.Multiple(() => {
                Assert.That(revised.SerialNumber, Is.EqualTo(first.SerialNumber));
                Assert.That(revised.Version, Is.EqualTo(2));
            });

            File.Delete(artifact);
            Zip("app.zip", ("README.md", "rebuilt"));
            Assert.That(DistSbom.Program.Main(generate), Is.EqualTo(0));
            DirectorySbomDocument rebuilt = DirectorySbomDocument.Parse(File.ReadAllBytes(sbomPath));
            Assert.Multiple(() => {
                Assert.That(rebuilt.SerialNumber, Is.Not.EqualTo(first.SerialNumber), "a different artifact gets a new SBOM");
                Assert.That(rebuilt.Version, Is.EqualTo(1));
            });
        }

        [Test]
        public void SymbolicLinksOfAnExtractedPackageAreRecordedAndCompared() {
            if (OperatingSystem.IsWindows()) {
                Assert.Ignore("Symbolic links need privileges on Windows.");
            }
            string package = Write("app.deb", "package bytes");
            string contents = Path.Combine(root, "extracted");
            Write("extracted/opt/app/bin/app", "#!/bin/sh");
            Directory.CreateDirectory(Path.Combine(contents, "usr/bin"));
            File.CreateSymbolicLink(Path.Combine(contents, "usr/bin/app"), "/opt/app/bin/app");

            Assert.That(DistSbom.Program.Main(["generate", "--artifact", package, "--name", "app", "--version", "1", "--supplier", Supplier,
                "--contents", contents]), Is.EqualTo(0));
            string sbomPath = ArtifactSbom.SbomPathFor(package);
            DirectorySbomDocument sbom = DirectorySbomDocument.Parse(File.ReadAllBytes(sbomPath));
            Assert.That(sbom.Properties[ArtifactSbom.LinksProperty], Is.EqualTo("usr/bin/app -> /opt/app/bin/app"));
            File.WriteAllBytes(sbomPath + DirectoryVerifier.SignatureSuffix, keys.SignDetached(File.ReadAllBytes(sbomPath)));
            Assert.That(ArtifactSbom.Verify(package, OpenPgpTrustStore.Load(trust), contents).Ok, Is.True);

            File.CreateSymbolicLink(Path.Combine(contents, "usr/bin/other"), "/tmp/elsewhere");
            Assert.That(ArtifactSbom.Verify(package, OpenPgpTrustStore.Load(trust), contents).Failures, Has.Some.Contains("symbolic links"));
        }

        /// <summary>The raw (unarmored) encoding of an armored detached signature.</summary>
        private static byte[] RawSignature(byte[] armored) {
            PgpSignatureList list = (PgpSignatureList)new PgpObjectFactory(PgpUtilities.GetDecoderStream(new MemoryStream(armored))).NextPgpObject();
            return list[0].GetEncoded();
        }

        [Test]
        public void CompressedOrOversizedSignatureFilesAreRefusedBeforeAnySignatureIsChecked() {
            PgpTestKeys keys = PgpTestKeys.Create();
            keys.WritePublicKey(Path.Combine(trust, "test.asc"));
            OpenPgpTrustStore store = OpenPgpTrustStore.Load(trust);
            byte[] data = Encoding.UTF8.GetBytes("sbom");
            byte[] signature = RawSignature(keys.SignDetached(data));
            Assert.That(store.Verify(data, signature, SbomPolicy.ENFORCED, DateTimeOffset.UtcNow).Valid, Is.True);

            using MemoryStream compressedOutput = new();
            PgpCompressedDataGenerator compressor = new(CompressionAlgorithmTag.Zip);
            using (Stream compressed = compressor.Open(compressedOutput)) {
                compressed.Write(signature);
            }
            byte[] manySignatures = [.. Enumerable.Repeat(signature, 17).SelectMany(bytes => bytes)];

            Assert.Multiple(() => {
                Assert.That(store.Verify(data, compressedOutput.ToArray(), SbomPolicy.ENFORCED, DateTimeOffset.UtcNow).Failures,
                    Has.Some.Contains("compressed data"));
                Assert.That(store.Verify(data, manySignatures, SbomPolicy.ENFORCED, DateTimeOffset.UtcNow).Failures,
                    Has.Some.Contains("more than 16 signatures"));
                Assert.That(store.Verify(data, new byte[64 * 1024 + 1], SbomPolicy.ENFORCED, DateTimeOffset.UtcNow).Failures,
                    Has.Some.Contains("larger than"));
            });
        }

        [Test]
        public void WeakSigningKeyIsRefused() {
            PgpTestKeys weak = PgpTestKeys.Create(rsaBits: 1024);
            weak.WritePublicKey(Path.Combine(trust, "weak.asc"));
            byte[] data = Encoding.UTF8.GetBytes("sbom");
            SignatureCheck check = OpenPgpTrustStore.Load(trust).Verify(data, weak.SignDetached(data), SbomPolicy.ENFORCED, DateTimeOffset.UtcNow);
            Assert.Multiple(() => {
                Assert.That(check.Valid, Is.False);
                Assert.That(check.Failures, Has.Some.Contains("at least 2048"));
            });
        }
    }
}
