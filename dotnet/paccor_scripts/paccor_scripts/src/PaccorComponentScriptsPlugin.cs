using HardwareManifestPlugin;
using HardwareManifestProto;
using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;

namespace paccor_scripts {
    /// <summary>
    /// Runs paccor's component gathering scripts (tcg_ccr.sh on Linux, tcg_ccr.ps1 on Windows).
    /// <para>
    /// Each run copies the plugin's <c>scripts/</c> directory into a fresh private temporary directory and runs the
    /// copy, then deletes it. When the host verified the plugin against its signed SBOM, the copy is made through
    /// <see cref="IPluginContext.ReadVerifiedFile"/>, so the scripts bash or PowerShell run are the bytes that were
    /// verified, even though they are read later than the plugin was loaded. The script output also goes to the
    /// temporary directory, never into the plugin directory.
    /// </para>
    /// </summary>
    public sealed class PaccorComponentScriptsPlugin : HardwareManifestPluginBase {
        /// <summary>Environment variable that overrides <see cref="Timeout"/>, in seconds.</summary>
        public const string TimeoutEnvironmentVariable = "PACCOR_SCRIPTS_TIMEOUT_SECONDS";

        private const string ScriptsDirectory = "scripts";

        public static readonly string TraitDescription = "paccor component gathering scripts";
        public static readonly string TraitDescriptionUri = "https://github.com/nsacyber/paccor/scripts";

        /// <summary>
        /// How long the scripts may run before their process tree is stopped. Ten minutes unless
        /// <see cref="TimeoutEnvironmentVariable"/> is set.
        /// </summary>
        public TimeSpan Timeout { get; set; } = TimeoutFromEnvironment() ?? ShellHelper.DefaultTimeout;

        /// <summary>What the scripts wrote to stderr on the last successful run (warnings), for the host to log.</summary>
        public string LastStandardError { get; private set; } = "";

        public PaccorComponentScriptsPlugin() {
            Name = "paccor_scripts";
            Description = "paccor component gathering scripts";
            CollectsV2HardwareInformation = true;
        }

        /// <exception cref="ShellCommandException">A script failed; the message carries the script's reason.</exception>
        /// <exception cref="TimeoutException">The scripts did not finish in time.</exception>
        /// <exception cref="InvalidDataException">The scripts produced no output, or a verified script changed.</exception>
        public override bool GatherHardwareIdentifiers() {
            string work = Directory.CreateTempSubdirectory("paccor_scripts-").FullName;
            try {
                string scripts = CopyScripts(work);
                ShellResult result;
                string json;
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) {
                    // The PowerShell script writes to a file to preserve data that redirection can corrupt.
                    string output = Path.Combine(work, "out.json");
                    result = Path.Combine(scripts, "windows", "tcg_ccr.ps1").Powershell(output, Timeout, scripts).GetAwaiter().GetResult();
                    json = File.Exists(output)
                        ? File.ReadAllText(output)
                        : throw new InvalidDataException("tcg_ccr.ps1 exited successfully without writing its output.");
                } else if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) {
                    result = Path.Combine(scripts, "tcg_ccr.sh").Bash(Timeout, scripts).GetAwaiter().GetResult();
                    json = result.StandardOutput;
                } else {
                    throw new PlatformNotSupportedException("paccor_scripts runs on Windows and Linux only.");
                }
                LastStandardError = result.StandardError;
                if (string.IsNullOrWhiteSpace(json)) {
                    throw new InvalidDataException("The paccor scripts produced no output." + Describe(result.StandardError));
                }
                ManifestV2 = ManifestV2.Parser.WithDiscardUnknownFields(true).ParseJson(json);
                return true;
            } finally {
                try {
                    Directory.Delete(work, recursive: true);
                } catch (IOException) {
                    // A leftover temporary copy is not worth failing collection over.
                } catch (UnauthorizedAccessException) {
                }
            }
        }

        /// <summary>
        /// Copy scripts/ into <paramref name="work"/>: through the host's context when there is one, otherwise from
        /// beside this assembly (when the plugin is constructed directly).
        /// </summary>
        /// <returns>The copied scripts directory.</returns>
        private string CopyScripts(string work) {
            string source = Context?.PluginDirectory
                            ?? Path.GetDirectoryName(typeof(PaccorComponentScriptsPlugin).Assembly.Location)
                            ?? throw new InvalidOperationException("The plugin directory is unknown; pass a plugin context.");
            string sourceScripts = Path.Combine(source, ScriptsDirectory);
            if (!Directory.Exists(sourceScripts)) {
                throw new DirectoryNotFoundException("The paccor scripts were not found in " + sourceScripts + ".");
            }
            string target = Path.Combine(work, ScriptsDirectory);
            foreach (string file in Directory.EnumerateFiles(sourceScripts, "*", SearchOption.AllDirectories)) {
                string relative = Path.GetRelativePath(source, file).Replace(Path.DirectorySeparatorChar, '/');
                byte[] content = Context != null ? Context.ReadVerifiedFile(relative) : File.ReadAllBytes(file);
                string destination = Path.Combine(target, Path.GetRelativePath(source, file)[(ScriptsDirectory.Length + 1)..]);
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                File.WriteAllBytes(destination, content);
            }
            return target;
        }

        private static TimeSpan? TimeoutFromEnvironment() {
            string? value = Environment.GetEnvironmentVariable(TimeoutEnvironmentVariable);
            return int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int seconds) && seconds > 0
                ? TimeSpan.FromSeconds(seconds)
                : null;
        }

        private static string Describe(string standardError) {
            return string.IsNullOrWhiteSpace(standardError) ? "" : " Error message: " + standardError.Trim();
        }
    }
}
