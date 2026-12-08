using System.Diagnostics;

namespace paccor_scripts {
    /// <summary>
    /// Result of a script that exited with status 0.
    /// </summary>
    /// <param name="ExitCode">The exit status (always 0 for a returned result).</param>
    /// <param name="StandardOutput">Everything the script wrote to stdout.</param>
    /// <param name="StandardError">Everything the script wrote to stderr; scripts write warnings there even on success.</param>
    public sealed record ShellResult(int ExitCode, string StandardOutput, string StandardError);

    /// <summary>
    /// A script exited with a non-zero status. The message carries the script's stderr, which is where the paccor
    /// scripts write the reason (for example a missing tool or missing SMBIOS data).
    /// </summary>
    public sealed class ShellCommandException(string command, int exitCode, string standardError)
        : Exception($"`{command}` failed with exit code {exitCode}. "
                    + (string.IsNullOrWhiteSpace(standardError) ? "It wrote nothing to stderr." : "Error message: " + standardError.Trim())) {
        public string Command { get; } = command;
        public int ExitCode { get; } = exitCode;
        public string StandardError { get; } = standardError;
    }

    public static class ShellHelper {
        /// <summary>
        /// Collection normally takes seconds; this bounds a hung tool (for example a stalled device query).
        /// </summary>
        public static readonly TimeSpan DefaultTimeout = TimeSpan.FromMinutes(10);

        /// <summary>
        /// Run a bash script with "/dev/stdout" as its output file argument.
        /// </summary>
        public static Task<ShellResult> Bash(this string script, TimeSpan? timeout = null, string? workingDirectory = null) {
            ProcessStartInfo info = StartInfo("/bin/bash", workingDirectory);
            info.ArgumentList.Add(script);
            info.ArgumentList.Add("/dev/stdout");
            return Run(info, timeout ?? DefaultTimeout);
        }

        /// <summary>
        /// Run a PowerShell script that writes its output to <paramref name="outFile"/>.
        /// </summary>
        public static Task<ShellResult> Powershell(this string script, string outFile, TimeSpan? timeout = null, string? workingDirectory = null) {
            ProcessStartInfo info = StartInfo("powershell.exe", workingDirectory);
            foreach (string argument in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, outFile }) {
                info.ArgumentList.Add(argument);
            }
            return Run(info, timeout ?? DefaultTimeout);
        }

        private static ProcessStartInfo StartInfo(string fileName, string? workingDirectory) {
            ProcessStartInfo info = new() {
                FileName = fileName,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            if (workingDirectory != null) {
                info.WorkingDirectory = workingDirectory;
            }
            return info;
        }

        /// <summary>
        /// Start the process, wait for it at most <paramref name="timeout"/>, and kill its whole process tree if it
        /// runs longer.
        /// </summary>
        /// <exception cref="ShellCommandException">The process exited with a non-zero status.</exception>
        /// <exception cref="TimeoutException">The process did not finish in time.</exception>
        public static async Task<ShellResult> Run(ProcessStartInfo info, TimeSpan timeout) {
            string command = Describe(info);
            using Process process = new();
            process.StartInfo = info;
            process.Start();

            // Read both streams concurrently so a full pipe cannot block the child.
            Task<string> outputTask = process.StandardOutput.ReadToEndAsync();
            Task<string> errorTask = process.StandardError.ReadToEndAsync();

            using CancellationTokenSource deadline = new(timeout);
            try {
                await process.WaitForExitAsync(deadline.Token).ConfigureAwait(false);
            } catch (OperationCanceledException) {
                try {
                    process.Kill(entireProcessTree: true);
                } catch (InvalidOperationException) {
                    // It exited between the deadline and the kill.
                }
                await process.WaitForExitAsync().ConfigureAwait(false);
                string partialError = await errorTask.ConfigureAwait(false);
                throw new TimeoutException($"`{command}` did not finish within {timeout}; its process tree was stopped."
                                           + (string.IsNullOrWhiteSpace(partialError) ? "" : " Error message: " + partialError.Trim()));
            }

            string output = await outputTask.ConfigureAwait(false);
            string error = await errorTask.ConfigureAwait(false);
            if (process.ExitCode != 0) {
                throw new ShellCommandException(command, process.ExitCode, error);
            }
            return new ShellResult(process.ExitCode, output, error);
        }

        private static string Describe(ProcessStartInfo info) {
            return info.FileName + " " + string.Join(" ", info.ArgumentList.Select(argument => argument.Contains(' ') ? "\"" + argument + "\"" : argument));
        }
    }
}
