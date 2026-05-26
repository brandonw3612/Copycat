using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;

namespace Copycat;

public partial class CopycatProxy
{
    [LibraryImport("copycat-go", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int StartProxy(int port, string certFolderPath);

    [LibraryImport("copycat-go")]
    private static unsafe partial void RegisterCallback(delegate* unmanaged[Cdecl]<IntPtr, void> callback);
    
    [LibraryImport("copycat-go")]
    private static partial void StopProxy();
    
    public event EventHandler<HeadersCapturedEventArgs>? HeadersCaptured;
    public event EventHandler<Exception>? Error;

    private static CopycatProxy? _activeInstance;
    private readonly string _certificateFolder;

    public CopycatProxy()
    {
        _certificateFolder = Path.Join(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ProjectCirrus",
            "Copycat"
        );
        Directory.CreateDirectory(_certificateFolder);
    }

    public int Start(int preferredPort = 3612)
    {
        _activeInstance = this;

        unsafe
        {
            RegisterCallback(&OnHeadersCapturedNative);
        }

        int actualPort = StartProxy(preferredPort, _certificateFolder);

        if (actualPort == -1)
        {
            throw new Exception("Failed to start Go proxy or setup CA certificate.");
        }

        TrustRootCertificate();

        return actualPort;
    }
    
    public void Terminate()
    {
        StopProxy();

        unsafe
        {
            RegisterCallback(null);
        }
        
        _activeInstance = null;
    }
    
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnHeadersCapturedNative(IntPtr jsonPtr)
    {
        if (jsonPtr == IntPtr.Zero || _activeInstance == null) return;

        try
        {
            string json = Marshal.PtrToStringUTF8(jsonPtr) ?? string.Empty;
            if (string.IsNullOrEmpty(json)) return;

            if (JsonNode.Parse(json) is JsonObject jsonObj)
            {
                _activeInstance.HeadersCaptured?.Invoke(_activeInstance, new HeadersCapturedEventArgs(jsonObj));
            }
        }
        catch (Exception ex)
        {
            _activeInstance.Error?.Invoke(_activeInstance, ex);
        }
    }
    
    private void TrustRootCertificate()
    {
        var crtFilePath = Path.Join(_certificateFolder, "copycat_ca.crt");
        if (!File.Exists(crtFilePath)) return;

        try
        {
            var cert = new X509Certificate2(crtFilePath);

            if (OperatingSystem.IsWindows())
            {
                using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
                store.Open(OpenFlags.ReadWrite);
                if (!store.Certificates.Contains(cert))
                {
                    store.Add(cert);
                }
            }
            else
            {
                throw new NotSupportedException("Other operating systems not supported.");
            }
        }
        catch (Exception ex)
        {
            Error?.Invoke(this, new Exception($"Failed to trust root certificate: {ex.Message}", ex));
        }
    }
}