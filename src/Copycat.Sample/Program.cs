namespace Copycat.Sample;

static class Program
{
    static void Main(string[] _)
    {
        Console.WriteLine("========== Copycat Proxy CLI Sample ==========");
        Console.WriteLine("[*] Initializing proxy sidecar service...");

        using var proxy = new CopycatProxy();

        proxy.HeadersCaptured += OnHeadersCaptured;
        proxy.Error += OnProxyError;

        try
        {
            int port = proxy.Start();

            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"[+] Proxy sidecar started. Now listening on port {port}");
            Console.WriteLine($"[+] Root CA trusted: {proxy.IsCertificateTrusted}");
            Console.ResetColor();

            Console.WriteLine("[*] Monitoring requests on /eapi/ ...\n");
            Console.WriteLine(">>> Press [Enter] to terminate the proxy and exit <<<\n");

            Console.ReadLine();
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[-] Failed to start the proxy: {ex.Message}");
            Console.ResetColor();
        }
        finally
        {
            Console.WriteLine("[*] Terminating proxy...");

            proxy.HeadersCaptured -= OnHeadersCaptured;
            proxy.Error -= OnProxyError;

            proxy.Terminate();

            Console.WriteLine("[+] Proxy server terminated. Exiting...");
        }
    }

    private static void OnHeadersCaptured(object? sender, HeadersCapturedEventArgs e)
    {
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine($"\n[+] Target request captured. Time: {DateTime.Now:HH:mm:ss}");
        Console.ResetColor();
    }

    private static void OnProxyError(object? sender, Exception ex)
    {
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine($"\n[!] Error thrown by the proxy server: {ex.Message}");
        Console.ResetColor();
    }
}
