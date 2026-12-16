using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

internal static class Program
{
    private const uint ProcessCreateThread = 0x0002;
    private const uint ProcessQueryInformation = 0x0400;
    private const uint ProcessVmOperation = 0x0008;
    private const uint ProcessVmWrite = 0x0020;
    private const uint MemCommit = 0x1000;
    private const uint MemReserve = 0x2000;
    private const uint PageReadWrite = 0x04;
    private const uint MemRelease = 0x8000;
    private const uint WaitObject0 = 0;
    private const uint WaitTimeout = 0x102;
    private const string WindowTitle = "Advanced IP Scanner Extended";
    private const string PayloadResourceName = "ExtendedPayload.zip";

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint VirtualAllocEx(nint process, nint address, nuint size, uint allocationType, uint protect);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualFreeEx(nint process, nint address, nuint size, uint freeType);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteProcessMemory(nint process, nint baseAddress, byte[] buffer, nuint size, out nuint written);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint CreateRemoteThread(nint process, nint attributes, nuint stackSize,
        nint startAddress, nint parameter, uint creationFlags, out uint threadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(nint handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeThread(nint thread, out uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(nint handle);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint LoadLibraryW(string fileName);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern nint GetProcAddress(nint module, string procName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(nint window, string text, string caption, uint type);

    [STAThread]
    private static int Main()
    {
        try
        {
            string runtimeRoot = ExtractRuntimePayload();
            string appFolder = Path.Combine(runtimeRoot, "vendor_reference", "extracted", "app", "Advanced IP Scanner v2");
            string scanner = Path.Combine(appFolder, "advanced_ip_scanner.exe");
            string extension = Path.Combine(runtimeRoot, "dist", "extension", "AIPSInsightsQt.dll");

            if (!File.Exists(scanner) || !File.Exists(extension))
            {
                MessageBoxW(0,
                    "The embedded scanner files are incomplete. Re-download Advanced IP Scanner Extended and try again.",
                    WindowTitle, 0x10);
                return 2;
            }

            using Process scannerProcess = Process.Start(new ProcessStartInfo
            {
                FileName = scanner,
                WorkingDirectory = appFolder,
                UseShellExecute = false
            }) ?? throw new InvalidOperationException("Windows could not start Advanced IP Scanner Extended.");

            scannerProcess.WaitForInputIdle(15000);
            if (!Inject(scannerProcess, extension))
            {
                MessageBoxW(0,
                    "Advanced IP Scanner Extended opened, but its network insights could not be attached. The scanner remains open.",
                    WindowTitle, 0x30);
                return 3;
            }
            return 0;
        }
        catch (Exception ex)
        {
            MessageBoxW(0, ex.Message, WindowTitle, 0x10);
            return 1;
        }
    }

    private static string ExtractRuntimePayload()
    {
        string payloadHash = typeof(Program).Assembly
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(attribute => attribute.Key == "PayloadSha256")?.Value ?? string.Empty;
        if (payloadHash.Length != 64 || payloadHash.Any(character => !Uri.IsHexDigit(character)))
            throw new InvalidOperationException("The embedded runtime version is missing. Rebuild the standalone executable.");

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData)) localAppData = Path.GetTempPath();
        string cacheRoot = Path.Combine(localAppData, "InternetSearcher", "Advanced IP Scanner Extended");
        string runtimeRoot = Path.Combine(cacheRoot, payloadHash.ToLowerInvariant());
        string markerPath = Path.Combine(runtimeRoot, ".payload-ready");
        string scannerPath = Path.Combine(runtimeRoot, "vendor_reference", "extracted", "app", "Advanced IP Scanner v2", "advanced_ip_scanner.exe");
        string extensionPath = Path.Combine(runtimeRoot, "dist", "extension", "AIPSInsightsQt.dll");
        if (File.Exists(markerPath) && File.Exists(scannerPath) && File.Exists(extensionPath)) return runtimeRoot;

        Directory.CreateDirectory(cacheRoot);
        using var mutex = new Mutex(false, $"Local\\InternetSearcher-Extended-{payloadHash.ToLowerInvariant()}");
        try { mutex.WaitOne(); }
        catch (AbandonedMutexException) { }
        try
        {
            if (File.Exists(markerPath) && File.Exists(scannerPath) && File.Exists(extensionPath)) return runtimeRoot;
            if (Directory.Exists(runtimeRoot))
                throw new InvalidDataException("The saved app runtime is incomplete. Remove its cache folder under LocalAppData and start this executable again.");

            string stagingRoot = Path.Combine(cacheRoot, $".extract-{payloadHash[..16]}-{Guid.NewGuid():N}");
            Directory.CreateDirectory(stagingRoot);
            try
            {
                using Stream payload = typeof(Program).Assembly.GetManifestResourceStream(PayloadResourceName)
                    ?? throw new InvalidDataException("The app runtime is missing from this executable.");
                using var archive = new ZipArchive(payload, ZipArchiveMode.Read, leaveOpen: false);
                string extractionPrefix = Path.GetFullPath(stagingRoot) + Path.DirectorySeparatorChar;
                foreach (ZipArchiveEntry entry in archive.Entries)
                {
                    string relativeName = entry.FullName.Replace('/', Path.DirectorySeparatorChar);
                    string destination = Path.GetFullPath(Path.Combine(stagingRoot, relativeName));
                    if (!destination.StartsWith(extractionPrefix, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("The bundled app runtime contains an unsafe path.");

                    if (entry.FullName.EndsWith('/'))
                    {
                        Directory.CreateDirectory(destination);
                        continue;
                    }

                    string? parent = Path.GetDirectoryName(destination);
                    if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                    using Stream input = entry.Open();
                    using var output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    input.CopyTo(output);
                }

                string extractedScanner = Path.Combine(stagingRoot, "vendor_reference", "extracted", "app", "Advanced IP Scanner v2", "advanced_ip_scanner.exe");
                string extractedExtension = Path.Combine(stagingRoot, "dist", "extension", "AIPSInsightsQt.dll");
                if (!File.Exists(extractedScanner) || !File.Exists(extractedExtension))
                    throw new InvalidDataException("The embedded scanner runtime is incomplete.");

                File.WriteAllText(Path.Combine(stagingRoot, ".payload-ready"), payloadHash);
                Directory.Move(stagingRoot, runtimeRoot);
                return runtimeRoot;
            }
            catch
            {
                if (Directory.Exists(stagingRoot)) Directory.Delete(stagingRoot, recursive: true);
                throw;
            }
        }
        finally
        {
            mutex.ReleaseMutex();
        }
    }

    private static bool Inject(Process target, string dllPath)
    {
        if (!Environment.Is64BitOperatingSystem && Environment.Is64BitProcess)
            throw new PlatformNotSupportedException("The extension launcher must run as x86.");

        nint process = OpenProcess(ProcessCreateThread | ProcessQueryInformation | ProcessVmOperation | ProcessVmWrite,
            false, (uint)target.Id);
        if (process == 0) throw new InvalidOperationException($"OpenProcess failed ({Marshal.GetLastWin32Error()}).");

        nint remoteText = 0;
        nint loadThread = 0;
        try
        {
            byte[] pathBytes = Encoding.Unicode.GetBytes(dllPath + "\0");
            remoteText = VirtualAllocEx(process, 0, (nuint)pathBytes.Length, MemCommit | MemReserve, PageReadWrite);
            if (remoteText == 0) throw new InvalidOperationException($"VirtualAllocEx failed ({Marshal.GetLastWin32Error()}).");
            if (!WriteProcessMemory(process, remoteText, pathBytes, (nuint)pathBytes.Length, out nuint written) || written != (nuint)pathBytes.Length)
                throw new InvalidOperationException($"WriteProcessMemory failed ({Marshal.GetLastWin32Error()}).");

            nint kernel = LoadLibraryW("kernel32.dll");
            nint loadLibrary = GetProcAddress(kernel, "LoadLibraryW");
            if (loadLibrary == 0) throw new InvalidOperationException($"GetProcAddress failed ({Marshal.GetLastWin32Error()}).");
            loadThread = CreateRemoteThread(process, 0, 0, loadLibrary, remoteText, 0, out _);
            if (loadThread == 0) throw new InvalidOperationException($"CreateRemoteThread failed ({Marshal.GetLastWin32Error()}).");
            uint wait = WaitForSingleObject(loadThread, 15000);
            if (wait == WaitTimeout) throw new TimeoutException("The scanner did not finish loading the extension in time.");
            if (wait != WaitObject0 || !GetExitCodeThread(loadThread, out uint moduleAddress) || moduleAddress == 0)
                throw new InvalidOperationException("Windows could not load the extension inside the scanner process.");
            CloseHandle(loadThread); loadThread = 0;
            VirtualFreeEx(process, remoteText, 0, MemRelease); remoteText = 0;

            return true;
        }
        finally
        {
            if (loadThread != 0) CloseHandle(loadThread);
            if (remoteText != 0) VirtualFreeEx(process, remoteText, 0, MemRelease);
            CloseHandle(process);
        }
    }
}
