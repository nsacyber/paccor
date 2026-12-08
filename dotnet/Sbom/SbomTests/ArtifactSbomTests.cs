using System.IO.Compression;
using DirectorySbom;
using SbomTestSupport;

namespace SbomTests {
    /// <summary>
    /// Release artifact SBOMs: zip archives read directly, extracted packages, artifacts without readable contents,
    /// and the safeguards against overwritten or missing SBOMs.
    /// </summary>
    [NonParallelizable]
    public class ArtifactSbomTests {
        private string root = "";
        private string dist = "";
        private string trust = "";
        private PgpTestKeys keys = null!;

        [OneTimeSetUp]
        public void Keys() {
            keys = PgpTestKeys.Create();
        }

        [SetUp]
        public void SetUp() {
            root = Directory.CreateTempSubdirectory("paccor-dist-sbom-tests-").FullName;
            dist = Directory.CreateDirectory(Path.Combine(root, "dist")).FullName;
            trust = Directory.CreateDirectory(Path.Combine(root, "trust")).FullName;
            keys.WritePublicKey(Path.Combine(trust, "release.asc"));
        }

        [TearDown]
        public void TearDown() {
            Directory.Delete(root, recursive: true);
        }

        private string Zip(string name, params (string Path, string Content)[] entries) {
            string path = Path.Combine(dist, name);
            using ZipArchive zip = ZipFile.Open(path, ZipArchiveMode.Create);
            foreach ((string entryPath, string content) in entries) {
                using StreamWriter writer = new(zip.CreateEntry(entryPath).Open());
                writer.Write(content);
            }
            return path;
        }

        private int Tool(params string[] args) => DistSbom.Program.Main(args);

        private int Generate(string artifact, params string[] extra) {
            return Tool(["generate", "--artifact", artifact, "--name", "paccor", "--version", "2.0", "--supplier", "paccor tests", .. extra]);
        }

        private void Sign(string artifact) {
            string sbom = ArtifactSbom.SbomPathFor(artifact);
            File.WriteAllBytes(sbom + DirectoryVerifier.SignatureSuffix, keys.SignDetached(File.ReadAllBytes(sbom)));
        }

        private DirectoryVerification Verify(string artifact, string? contents = null) {
            return ArtifactSbom.Verify(artifact, OpenPgpTrustStore.Load(trust), contents);
        }

        [Test]
        public void ZipArchiveIsInventoriedAndVerified() {
            string artifact = Zip("paccor-2.0.zip", ("bin/paccor", "#!/bin/sh"), ("lib/paccor.jar", "jar"), ("docs/", ""));
            Assert.That(Generate(artifact), Is.EqualTo(0));
            DirectorySbomDocument sbom = DirectorySbomDocument.Parse(File.ReadAllBytes(ArtifactSbom.SbomPathFor(artifact)));
            Assert.Multiple(() => {
                Assert.That(sbom.Files.Select(f => f.Path), Is.EqualTo(new[] { "bin/paccor", "lib/paccor.jar" }));
                Assert.That(sbom.ComponentHashes.Keys, Is.EqualTo(new[] { DigestAlgorithms.Sha384 }));
                Assert.That(sbom.Properties[ArtifactSbom.ContentsProperty], Is.EqualTo(ArtifactSbom.ContentsArchive));
            });

            Assert.That(Verify(artifact).Failures, Has.Some.Contains("not signed"));
            Sign(artifact);
            DirectoryVerification result = Verify(artifact);
            Assert.That(result.Ok, Is.True, string.Join(" ", result.Failures));
            Assert.That(Tool("verify", "--artifact", artifact, "--trust", trust), Is.EqualTo(0));
        }

        [Test]
        public void ChangedArchiveFailsOnItsDigestAndItsContents() {
            string artifact = Zip("paccor-2.0.zip", ("lib/paccor.jar", "jar"));
            Generate(artifact);
            Sign(artifact);
            File.Delete(artifact);
            Zip("paccor-2.0.zip", ("lib/paccor.jar", "tampered"), ("lib/extra.jar", "x"));

            DirectoryVerification result = Verify(artifact);

            Assert.That(result.Ok, Is.False);
            Assert.That(result.Failures, Has.Some.Contains("of the artifact paccor-2.0.zip does not match"));
            Assert.That(result.Failures, Has.Some.Contains("SHA-384 of lib/paccor.jar does not match"));
            Assert.That(result.Failures, Has.Some.Contains("File is not in the SBOM: lib/extra.jar"));
        }

        [Test]
        public void ExtractedPackageContentsMustBeGivenToVerify() {
            string artifact = Path.Combine(dist, "paccor_2.0_all.deb");
            File.WriteAllText(artifact, "not a zip");
            string contents = Directory.CreateDirectory(Path.Combine(root, "deb")).FullName;
            Directory.CreateDirectory(Path.Combine(contents, "opt", "paccor"));
            File.WriteAllText(Path.Combine(contents, "opt", "paccor", "paccor.jar"), "jar");
            Assert.That(Generate(artifact, "--contents", contents), Is.EqualTo(0));
            Sign(artifact);

            Assert.That(Verify(artifact).Failures, Has.Some.Contains("extract the package"));
            Assert.That(Verify(artifact, contents).Ok, Is.True);
            File.WriteAllText(Path.Combine(contents, "opt", "paccor", "planted.sh"), "x");
            Assert.That(Verify(artifact, contents).Failures, Has.Some.Contains("File is not in the SBOM: opt/paccor/planted.sh"));
        }

        [Test]
        public void ArtifactWithoutReadableContentsIsCheckedByItsDigest() {
            string artifact = Path.Combine(dist, "paccor.msi");
            File.WriteAllText(artifact, "installer");
            Generate(artifact);
            Sign(artifact);
            Assert.That(Verify(artifact).Ok, Is.True);
            File.AppendAllText(artifact, "!");
            Assert.That(Verify(artifact).Failures, Has.Some.Contains("of the artifact paccor.msi does not match"));
        }

        [Test]
        public void SignedSbomIsNotSilentlyReplaced() {
            string artifact = Zip("paccor-2.0.zip", ("lib/paccor.jar", "jar"));
            Generate(artifact);
            Sign(artifact);

            Assert.That(Generate(artifact), Is.EqualTo(2));
            Assert.That(File.Exists(ArtifactSbom.SbomPathFor(artifact) + DirectoryVerifier.SignatureSuffix), Is.True);

            Assert.That(Generate(artifact, "--replace-signed"), Is.EqualTo(0));
            Assert.That(File.Exists(ArtifactSbom.SbomPathFor(artifact) + DirectoryVerifier.SignatureSuffix), Is.False,
                "the old signature no longer matches and is removed");
        }

        [Test]
        public void CheckListsArtifactsWithoutASignedSbom() {
            string signed = Zip("paccor-2.0.zip", ("a", "a"));
            string unsigned = Zip("paccor-2.0-sources.jar", ("b", "b"));
            File.WriteAllText(Path.Combine(dist, "paccor_2.0_all.deb"), "deb");
            File.WriteAllText(Path.Combine(dist, "notes.txt"), "not an artifact");
            Generate(signed);
            Sign(signed);
            Generate(unsigned);

            IReadOnlyList<string> missing = ArtifactSbom.Unsigned(dist);

            Assert.That(missing, Is.EqualTo(new[] {
                "paccor-2.0-sources.jar: the SBOM is not signed (paccor-2.0-sources.jar.cdx.json.asc)",
                "paccor_2.0_all.deb: no SBOM (paccor_2.0_all.deb.cdx.json)",
                "paccor_2.0_all.deb: the SBOM is not signed (paccor_2.0_all.deb.cdx.json.asc)"
            }));
            Assert.That(Tool("check", "--dir", dist), Is.EqualTo(1));
            Assert.That(Tool("check", "--dir", dist, "--pattern", "*.zip"), Is.EqualTo(0));
        }

        [Test]
        public void ExclusionsCannotHideCodeInAnArchive() {
            string artifact = Zip("paccor-2.0.zip", ("lib/paccor.jar", "jar"), ("conf/settings.json", "{}"), ("bin/run.sh", "x"));
            Assert.That(Generate(artifact, "--exclude", "conf/*.json"), Is.EqualTo(0));
            Assert.That(DirectorySbomDocument.Parse(File.ReadAllBytes(ArtifactSbom.SbomPathFor(artifact))).Files.Select(f => f.Path),
                Is.EqualTo(new[] { "bin/run.sh", "lib/paccor.jar" }));
            Assert.That(Generate(artifact, "--exclude", "bin/*"), Is.EqualTo(2));
        }
    }
}
