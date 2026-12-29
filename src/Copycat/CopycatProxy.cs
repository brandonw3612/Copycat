using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Copycat;

/// <summary>
/// Manages the lifecycle of the Copycat MITM proxy sidecar process and exposes captured traffic events.
/// </summary>
public sealed class CopycatProxy : IDisposable
{
    /// <summary>
    /// Raised when the sidecar captures and purifies a target request payload.
    /// </summary>
    public event EventHandler<HeadersCapturedEventArgs>? HeadersCaptured;

    /// <summary>
    /// Raised when the sidecar reports a non-fatal error or exits unexpectedly.
    /// </summary>
    public event EventHandler<Exception>? Error;

    private readonly object _lock = new();
    private readonly string _certificateFolder;
    private readonly string? _executableOverridePath;

    private Process? _process;
    private StreamWriter? _stdinWriter;
    private CancellationTokenSource? _ioCts;
    private readonly StringBuilder _stderrBuffer = new();
    private readonly Dictionary<string, TaskCompletionSource<SidecarEvent>> _pendingCommands = new();
    private TaskCompletionSource<SidecarEvent>? _startupTcs;

    private bool _isRunning;
    private int? _port;
    private bool _isCertificateTrusted;
    private bool _isSystemProxyEnabled;
    private bool _disposed;

    /// <summary>
    /// Gets the directory storing the Copycat CA certificate, private key, and proxy backup state.
    /// </summary>
    public string CertificateDirectory => _certificateFolder;

    /// <summary>
    /// Gets the path to the Copycat root CA certificate file (<c>copycat_ca.crt</c>).
    /// </summary>
    public string CaCertificatePath => Path.Join(_certificateFolder, "copycat_ca.crt");

    /// <summary>
    /// Gets the path to the Copycat root CA private key file (<c>copycat_ca.key</c>).
    /// </summary>
    public string CaPrivateKeyPath => Path.Join(_certificateFolder, "copycat_ca.key");

    /// <summary>
    /// Gets whether the sidecar proxy process is currently running.
    /// </summary>
    public bool IsRunning
    {
        get
        {
            lock (_lock) return _isRunning;
        }
    }

    /// <summary>
    /// Gets the bound local port when running, or <see langword="null"/> when stopped.
    /// </summary>
    public int? Port
    {
        get
        {
            lock (_lock) return _port;
        }
    }

    /// <summary>
    /// Gets whether the root CA certificate was reported as trusted by the sidecar.
    /// </summary>
    public bool IsCertificateTrusted
    {
        get
        {
            lock (_lock) return _isCertificateTrusted;
        }
    }

    /// <summary>
    /// Gets whether OS system proxy configuration is currently enabled by the sidecar.
    /// </summary>
    public bool IsSystemProxyEnabled
    {
        get
        {
            lock (_lock) return _isSystemProxyEnabled;
        }
    }

    /// <summary>
    /// Initializes a new <see cref="CopycatProxy"/> using the platform default data directory and bundled sidecar binary.
    /// </summary>
    public CopycatProxy() : this(null, null)
    {
    }

    /// <summary>
    /// Initializes a new <see cref="CopycatProxy"/> with optional custom certificate directory and sidecar executable path.
    /// </summary>
    /// <param name="certificateDirectory">Optional override for the CA certificate and state directory.</param>
    /// <param name="executablePath">Optional override for the <c>copycat</c> sidecar executable path.</param>
    public CopycatProxy(string? certificateDirectory, string? executablePath = null)
    {
        _executableOverridePath = string.IsNullOrWhiteSpace(executablePath) ? null : executablePath;
        _certificateFolder = string.IsNullOrWhiteSpace(certificateDirectory)
            ? ResolveDefaultDataDirectory()
            : certificateDirectory;
        Directory.CreateDirectory(_certificateFolder);
    }

    /// <summary>
    /// Resolves the path to the platform-appropriate <c>copycat</c> sidecar executable.
    /// </summary>
    /// <returns>The resolved absolute path to the executable.</returns>
    /// <exception cref="FileNotFoundException">Thrown when the sidecar binary cannot be found.</exception>
    public string ResolveExecutablePath()
    {
        var path = TryResolveExecutablePath(_executableOverridePath);
        if (path is null)
        {
            throw new FileNotFoundException(
                $"Could not locate the Copycat sidecar executable for runtime '{GetCurrentRid()}'. " +
                "Ensure the native sidecar binary is packaged or set COPYCAT_BINARY_PATH.");
        }

        EnsureUnixExecutablePermission(path);
        return path;
    }

    /// <summary>
    /// Starts the Copycat sidecar proxy server and returns the actual listening port.
    /// </summary>
    /// <param name="preferredPort">Preferred local TCP port (0 selects an ephemeral port; falls back automatically if busy).</param>
    /// <param name="autoTrustCertificate">Whether to automatically trust the generated root CA in the OS trust store.</param>
    /// <param name="enableSystemProxy">Whether to automatically configure the OS system proxy and restore it on exit.</param>
    /// <param name="mitmDomains">Optional list of domains/wildcards to MITM (defaults to NetEase Cloud Music domains).</param>
    /// <param name="mitmAll">When <see langword="true"/>, intercepts all HTTPS hosts instead of filtering by domain.</param>
    /// <param name="allowAnonymous">When <see langword="true"/>, emits captures even when <c>MUSIC_U</c> is absent.</param>
    /// <returns>The actual TCP port the sidecar is listening on.</returns>
    public int Start(
        int preferredPort = 3612,
        bool autoTrustCertificate = true,
        bool enableSystemProxy = false,
        IEnumerable<string>? mitmDomains = null,
        bool mitmAll = false,
        bool allowAnonymous = false)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_lock)
        {
            if (_isRunning && _port is { } existingPort)
            {
                return existingPort;
            }
        }

        Directory.CreateDirectory(_certificateFolder);
        var exePath = ResolveExecutablePath();

        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };

        psi.ArgumentList.Add("serve");
        psi.ArgumentList.Add("--port");
        psi.ArgumentList.Add(preferredPort.ToString());
        psi.ArgumentList.Add("--cert-dir");
        psi.ArgumentList.Add(_certificateFolder);

        if (autoTrustCertificate)
        {
            psi.ArgumentList.Add("--auto-trust");
        }
        if (enableSystemProxy)
        {
            psi.ArgumentList.Add("--system-proxy");
        }
        if (mitmDomains is not null)
        {
            var domains = string.Join(",", mitmDomains.Where(static d => !string.IsNullOrWhiteSpace(d)));
            if (!string.IsNullOrEmpty(domains))
            {
                psi.ArgumentList.Add("--mitm-domains");
                psi.ArgumentList.Add(domains);
            }
        }
        if (mitmAll)
        {
            psi.ArgumentList.Add("--mitm-all");
        }
        if (allowAnonymous)
        {
            psi.ArgumentList.Add("--allow-anonymous");
        }

        var proc = new Process
        {
            StartInfo = psi,
            EnableRaisingEvents = true,
        };

        var readyTcs = new TaskCompletionSource<SidecarEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
        var ioCts = new CancellationTokenSource();

        lock (_lock)
        {
            _process = proc;
            _ioCts = ioCts;
            _stderrBuffer.Clear();
            _startupTcs = readyTcs;
        }

        proc.Exited += (_, _) => HandleProcessExited(proc);

        try
        {
            if (!proc.Start())
            {
                CleanupProcessState();
                throw new InvalidOperationException("Failed to start Copycat sidecar process.");
            }
        }
        catch
        {
            CleanupProcessState();
            throw;
        }

        lock (_lock)
        {
            _stdinWriter = proc.StandardInput;
            _stdinWriter.AutoFlush = true;
        }

        _ = Task.Run(() => ReadStdoutLoopAsync(proc.StandardOutput, ioCts.Token));
        _ = Task.Run(() => ReadStderrLoopAsync(proc.StandardError, ioCts.Token));

        // Allow ample time when autoTrustCertificate triggers an interactive OS trust prompt.
        var startupTimeout = autoTrustCertificate ? TimeSpan.FromSeconds(120) : TimeSpan.FromSeconds(15);
        if (!readyTcs.Task.Wait(startupTimeout))
        {
            Terminate();
            throw new TimeoutException("Timed out waiting for Copycat sidecar ready event.");
        }

        SidecarEvent readyEvent;
        try
        {
            readyEvent = readyTcs.Task.GetAwaiter().GetResult();
        }
        catch
        {
            Terminate();
            throw;
        }

        if (readyEvent.Port <= 0)
        {
            Terminate();
            throw new InvalidOperationException("Copycat sidecar failed to bind a valid proxy port.");
        }

        lock (_lock)
        {
            _isRunning = true;
            _port = readyEvent.Port;
            _isCertificateTrusted = readyEvent.CertTrusted ?? false;
            _isSystemProxyEnabled = readyEvent.SystemProxy ?? false;
        }

        return readyEvent.Port;
    }

    /// <summary>
    /// Stops the running sidecar gracefully, allowing it to restore any configured system proxy.
    /// </summary>
    public void Stop()
    {
        Terminate();
    }

    /// <summary>
    /// Stops the running sidecar gracefully, allowing it to restore any configured system proxy.
    /// </summary>
    public void Terminate()
    {
        Process? proc;
        StreamWriter? stdin;
        CancellationTokenSource? ioCts;
        TaskCompletionSource<SidecarEvent>? startupTcs;
        List<TaskCompletionSource<SidecarEvent>> waiters;

        lock (_lock)
        {
            proc = _process;
            stdin = _stdinWriter;
            ioCts = _ioCts;
            startupTcs = _startupTcs;
            waiters = [.. _pendingCommands.Values];

            _process = null;
            _stdinWriter = null;
            _ioCts = null;
            _startupTcs = null;
            _pendingCommands.Clear();
            _isRunning = false;
            _port = null;
            _isSystemProxyEnabled = false;
        }

        startupTcs?.TrySetException(new OperationCanceledException("Copycat sidecar was terminated."));
        foreach (var waiter in waiters)
        {
            waiter.TrySetException(new OperationCanceledException("Copycat sidecar was terminated."));
        }

        if (stdin is not null)
        {
            try
            {
                stdin.WriteLine("{\"cmd\":\"stop\"}");
                stdin.Flush();
            }
            catch
            {
                // Best effort; closing stdin also triggers EOF shutdown.
            }

            try
            {
                stdin.Close();
            }
            catch
            {
                // Ignore close failures.
            }
        }

        if (proc is not null)
        {
            try
            {
                if (!proc.HasExited && !proc.WaitForExit(3000))
                {
                    proc.Kill(entireProcessTree: true);
                    proc.WaitForExit(1000);
                }
            }
            catch
            {
                // Ignore process exit race conditions.
            }
            finally
            {
                proc.Dispose();
            }
        }

        if (ioCts is not null)
        {
            try
            {
                ioCts.Cancel();
            }
            catch
            {
                // Ignore cancellation failures.
            }
            ioCts.Dispose();
        }
    }

    /// <summary>
    /// Installs the Copycat root CA certificate into the OS user trust store via the Go sidecar.
    /// </summary>
    public void TrustRootCertificate()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (IsRunning)
        {
            var ev = SendCommandAndWait("trust_ca", TimeSpan.FromSeconds(120));
            lock (_lock)
            {
                _isCertificateTrusted = ev.CertTrusted ?? true;
            }
            return;
        }

        var stdout = RunOneShotCli(["trust-ca", "--cert-dir", _certificateFolder, "--json"]);
        var output = JsonSerializer.Deserialize(stdout, SidecarJsonContext.Default.TrustCaOutput);
        lock (_lock)
        {
            _isCertificateTrusted = output?.Trusted ?? true;
        }
    }

    /// <summary>
    /// Checks whether the Copycat root CA certificate is currently trusted by the OS.
    /// </summary>
    /// <returns><see langword="true"/> if trusted; otherwise <see langword="false"/>.</returns>
    public bool CheckCertificateTrust()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var stdout = RunOneShotCli(["trust-ca", "--cert-dir", _certificateFolder, "--check-only", "--json"]);
        var output = JsonSerializer.Deserialize(stdout, SidecarJsonContext.Default.TrustCaOutput);
        var trusted = output?.Trusted ?? false;
        lock (_lock)
        {
            _isCertificateTrusted = trusted;
        }
        return trusted;
    }

    /// <summary>
    /// Dynamically enables or disables OS system proxy configuration while the sidecar is running.
    /// </summary>
    /// <param name="enabled"><see langword="true"/> to enable system proxy; <see langword="false"/> to restore.</param>
    public void SetSystemProxyEnabled(bool enabled)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (!IsRunning)
        {
            throw new InvalidOperationException("Copycat sidecar is not running.");
        }

        var cmd = enabled ? "enable_system_proxy" : "disable_system_proxy";
        var ev = SendCommandAndWait(cmd, TimeSpan.FromSeconds(15));
        lock (_lock)
        {
            _isSystemProxyEnabled = ev.SystemProxy ?? enabled;
        }
    }

    /// <summary>
    /// Restores any saved system proxy backup snapshot left by a previous unclean exit.
    /// </summary>
    /// <returns><see langword="true"/> if a backup snapshot was found and restored; otherwise <see langword="false"/>.</returns>
    public bool RestoreSystemProxy()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var stdout = RunOneShotCli(["restore-proxy", "--cert-dir", _certificateFolder, "--json"]);
        var output = JsonSerializer.Deserialize(stdout, SidecarJsonContext.Default.RestoreProxyOutput);
        return output?.Restored ?? false;
    }

    /// <summary>
    /// Clears the sidecar deduplication cache so identical subsequent requests are emitted again.
    /// </summary>
    public void ResetCaptureCache()
    {
        if (!IsRunning) return;
        try
        {
            WriteCommand(new SidecarCommand { Cmd = "reset" });
        }
        catch
        {
            // Ignore write errors if process is shutting down.
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Terminate();
    }

    private SidecarEvent SendCommandAndWait(string cmd, TimeSpan timeout)
    {
        var id = Guid.NewGuid().ToString("N");
        var tcs = new TaskCompletionSource<SidecarEvent>(TaskCreationOptions.RunContinuationsAsynchronously);

        lock (_lock)
        {
            _pendingCommands[id] = tcs;
        }

        try
        {
            WriteCommand(new SidecarCommand { Id = id, Cmd = cmd });
        }
        catch
        {
            lock (_lock)
            {
                _pendingCommands.Remove(id);
            }
            throw;
        }

        if (!tcs.Task.Wait(timeout))
        {
            lock (_lock)
            {
                _pendingCommands.Remove(id);
            }
            throw new TimeoutException($"Timed out waiting for Copycat sidecar response to '{cmd}'.");
        }

        return tcs.Task.GetAwaiter().GetResult();
    }

    private void WriteCommand(SidecarCommand command)
    {
        var json = JsonSerializer.Serialize(command, SidecarJsonContext.Default.SidecarCommand);
        StreamWriter? writer;
        lock (_lock)
        {
            writer = _stdinWriter;
        }
        if (writer is null)
        {
            throw new InvalidOperationException("Copycat sidecar stdin is closed.");
        }
        writer.WriteLine(json);
        writer.Flush();
    }

    private string RunOneShotCli(string[] arguments)
    {
        var exePath = ResolveExecutablePath();
        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var arg in arguments)
        {
            psi.ArgumentList.Add(arg);
        }

        using var proc = Process.Start(psi)
            ?? throw new InvalidOperationException("Failed to start Copycat sidecar executable.");

        var stdoutTask = proc.StandardOutput.ReadToEndAsync();
        var stderrTask = proc.StandardError.ReadToEndAsync();
        proc.WaitForExit();

        var stdout = stdoutTask.GetAwaiter().GetResult();
        var stderr = stderrTask.GetAwaiter().GetResult().Trim();

        if (proc.ExitCode != 0)
        {
            var detail = string.IsNullOrEmpty(stderr) ? $"exit code {proc.ExitCode}" : stderr;
            throw new InvalidOperationException($"Copycat command '{arguments[0]}' failed: {detail}");
        }

        return stdout;
    }

    private async Task ReadStdoutLoopAsync(StreamReader reader, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null)
                {
                    break;
                }
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }
                HandleStdoutLine(line);
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
        catch (Exception ex)
        {
            Error?.Invoke(this, ex);
        }
    }

    private async Task ReadStderrLoopAsync(StreamReader reader, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null)
                {
                    break;
                }
                lock (_lock)
                {
                    if (_stderrBuffer.Length > 0)
                    {
                        _stderrBuffer.AppendLine();
                    }
                    _stderrBuffer.Append(line);
                }
            }
        }
        catch
        {
            // Ignore stderr close errors on shutdown.
        }
    }

    private void HandleStdoutLine(string line)
    {
        SidecarEvent? ev;
        try
        {
            ev = JsonSerializer.Deserialize(line, SidecarJsonContext.Default.SidecarEvent);
        }
        catch (Exception ex)
        {
            Error?.Invoke(this, ex);
            return;
        }

        if (ev is null || string.IsNullOrEmpty(ev.Type))
        {
            return;
        }

        switch (ev.Type)
        {
            case "ready":
                TaskCompletionSource<SidecarEvent>? readyTcs;
                lock (_lock)
                {
                    readyTcs = _startupTcs;
                    _startupTcs = null;
                }
                readyTcs?.TrySetResult(ev);
                break;

            case "headers":
                if (ev.Data is not { } dataElem)
                {
                    return;
                }
                try
                {
                    if (JsonNode.Parse(dataElem.GetRawText()) is JsonObject jsonObj)
                    {
                        HeadersCaptured?.Invoke(this, new HeadersCapturedEventArgs(jsonObj));
                    }
                }
                catch (Exception ex)
                {
                    Error?.Invoke(this, ex);
                }
                break;

            case "trust_result":
            case "system_proxy_result":
                if (!string.IsNullOrEmpty(ev.Id))
                {
                    TaskCompletionSource<SidecarEvent>? waiter;
                    lock (_lock)
                    {
                        _pendingCommands.Remove(ev.Id, out waiter);
                        if (ev.Type == "trust_result" && ev.CertTrusted is { } trusted)
                        {
                            _isCertificateTrusted = trusted;
                        }
                        if (ev.Type == "system_proxy_result" && ev.SystemProxy is { } sp)
                        {
                            _isSystemProxyEnabled = sp;
                        }
                    }
                    waiter?.TrySetResult(ev);
                }
                break;

            case "error":
                var message = string.IsNullOrEmpty(ev.Message) ? "Unknown sidecar error." : ev.Message;
                var errorEx = new InvalidOperationException(
                    ev.Code == "trust_failed"
                        ? $"Failed to trust root certificate: {message}"
                        : message);

                if (!string.IsNullOrEmpty(ev.Id))
                {
                    TaskCompletionSource<SidecarEvent>? waiter;
                    lock (_lock)
                    {
                        _pendingCommands.Remove(ev.Id, out waiter);
                    }
                    if (waiter is not null)
                    {
                        waiter.TrySetException(errorEx);
                        return;
                    }
                }

                // Preserve legacy .NET Start() behavior: trust_failed during auto-trust raises Error
                // without aborting proxy startup; fatal startup errors fail Start() directly.
                if (ev.Code is "ca_setup_failed" or "proxy_start_failed")
                {
                    TaskCompletionSource<SidecarEvent>? startupTcs;
                    lock (_lock)
                    {
                        startupTcs = _startupTcs;
                        _startupTcs = null;
                    }
                    if (startupTcs is not null)
                    {
                        startupTcs.TrySetException(errorEx);
                        return;
                    }
                }

                Error?.Invoke(this, errorEx);
                break;

            case "stopped":
                break;
        }
    }

    private void HandleProcessExited(Process exitedProc)
    {
        bool wasActive;
        bool wasRunning;
        string stderrText;
        TaskCompletionSource<SidecarEvent>? startupTcs;
        List<TaskCompletionSource<SidecarEvent>> waiters;

        lock (_lock)
        {
            wasActive = ReferenceEquals(_process, exitedProc);
            wasRunning = _isRunning;
            stderrText = _stderrBuffer.ToString().Trim();
            startupTcs = _startupTcs;
            waiters = [.. _pendingCommands.Values];

            if (wasActive)
            {
                _process = null;
                _stdinWriter = null;
                _startupTcs = null;
                _pendingCommands.Clear();
                _isRunning = false;
                _port = null;
                _isSystemProxyEnabled = false;
            }
        }

        int exitCode;
        try
        {
            exitCode = exitedProc.ExitCode;
        }
        catch
        {
            exitCode = -1;
        }

        var detail = string.IsNullOrEmpty(stderrText)
            ? $"Copycat sidecar exited unexpectedly (exit code {exitCode})."
            : $"Copycat sidecar exited unexpectedly (exit code {exitCode}): {stderrText}";
        var ex = new InvalidOperationException(detail);

        startupTcs?.TrySetException(ex);
        foreach (var waiter in waiters)
        {
            waiter.TrySetException(ex);
        }

        if (wasActive && wasRunning && exitCode != 0)
        {
            Error?.Invoke(this, ex);
        }
    }

    private void CleanupProcessState()
    {
        lock (_lock)
        {
            _process = null;
            _stdinWriter = null;
            _ioCts?.Dispose();
            _ioCts = null;
            _startupTcs = null;
            _isRunning = false;
            _port = null;
            _isSystemProxyEnabled = false;
        }
    }

    private static string ResolveDefaultDataDirectory()
    {
        if (OperatingSystem.IsMacOS())
        {
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(home))
            {
                return Path.Join(home, "Library", "Application Support", "ProjectCirrus", "Copycat");
            }
        }

        return Path.Join(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ProjectCirrus",
            "Copycat");
    }

    private static string? TryResolveExecutablePath(string? overridePath)
    {
        if (!string.IsNullOrEmpty(overridePath))
        {
            return File.Exists(overridePath) ? Path.GetFullPath(overridePath) : null;
        }

        var envPath = Environment.GetEnvironmentVariable("COPYCAT_BINARY_PATH");
        if (!string.IsNullOrWhiteSpace(envPath) && File.Exists(envPath))
        {
            return Path.GetFullPath(envPath);
        }

        var exeName = OperatingSystem.IsWindows() ? "copycat.exe" : "copycat";
        var baseDir = AppContext.BaseDirectory;

        // 1. RID-specific publish / NativeAOT / WinUI output root.
        var directPath = Path.Join(baseDir, exeName);
        if (File.Exists(directPath))
        {
            return directPath;
        }

        // 2. Portable build output (runtimes/<rid>/native/copycat[.exe]).
        var rid = GetCurrentRid();
        if (!string.IsNullOrEmpty(rid))
        {
            var ridPath = Path.Join(baseDir, "runtimes", rid, "native", exeName);
            if (File.Exists(ridPath))
            {
                return ridPath;
            }
        }

        return null;
    }

    private static string GetCurrentRid()
    {
        var arch = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => "x64",
            Architecture.Arm64 => "arm64",
            _ => string.Empty
        };

        if (string.IsNullOrEmpty(arch)) return string.Empty;

        if (OperatingSystem.IsWindows()) return $"win-{arch}";
        if (OperatingSystem.IsMacOS()) return $"osx-{arch}";
        if (OperatingSystem.IsLinux()) return $"linux-{arch}";
        return string.Empty;
    }

    private static void EnsureUnixExecutablePermission(string path)
    {
        if (OperatingSystem.IsWindows()) return;
        try
        {
            var mode = File.GetUnixFileMode(path);
            if ((mode & UnixFileMode.UserExecute) == 0)
            {
                File.SetUnixFileMode(path, mode | UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute);
            }
        }
        catch
        {
            // Ignore permission errors on read-only volumes or already-executable bundles.
        }
    }
}
