using System.Diagnostics;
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
        string repo = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, ".."));
        string appFolder = Path.Combine(repo, "vendor_reference", "extracted", "app", "Advanced IP Scanner v2");
        string scanner = Path.Combine(appFolder, "advanced_ip_scanner.exe");
        string extension = Path.Combine(repo, "dist", "extension", "AIPSInsights.dll");

        if (!File.Exists(scanner) || !File.Exists(extension))
        {
            MessageBoxW(0,
                "The original Advanced IP Scanner files or the extension DLL are missing. Rebuild the project from the repository root.",
                "Advanced IP Scanner", 0x10);
            return 2;
        }

        try
        {
            using Process scannerProcess = Process.Start(new ProcessStartInfo
            {
                FileName = scanner,
                WorkingDirectory = appFolder,
                UseShellExecute = false
            }) ?? throw new InvalidOperationException("Windows could not start the original scanner.");

            scannerProcess.WaitForInputIdle(15000);
            if (!Inject(scannerProcess, extension))
            {
                MessageBoxW(0,
                    "Advanced IP Scanner opened, but its network insights extension could not be attached. The original scanner remains open.",
                    "Advanced IP Scanner", 0x30);
                return 3;
            }
            return 0;
        }
        catch (Exception ex)
        {
            MessageBoxW(0, ex.Message, "Advanced IP Scanner", 0x10);
            return 1;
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

            nint localModule = LoadLibraryW(dllPath);
            if (localModule == 0) throw new InvalidOperationException($"The extension could not be loaded locally ({Marshal.GetLastWin32Error()}).");
            nint localStart = GetProcAddress(localModule, "AIPSStartExtension");
            if (localStart == 0) throw new InvalidOperationException("The extension start entry point is missing.");
            uint offset = unchecked((uint)(localStart.ToInt64() - localModule.ToInt64()));
            nint remoteStart = unchecked((nint)(moduleAddress + offset));
            nint startThread = CreateRemoteThread(process, 0, 0, remoteStart, 0, 0, out _);
            if (startThread == 0) throw new InvalidOperationException($"Extension start failed ({Marshal.GetLastWin32Error()}).");
            uint startWait = WaitForSingleObject(startThread, 10000);
            if (startWait == WaitTimeout) throw new TimeoutException("The extension did not finish initializing in time.");
            CloseHandle(startThread);
            return startWait == WaitObject0;
        }
        finally
        {
            if (loadThread != 0) CloseHandle(loadThread);
            if (remoteText != 0) VirtualFreeEx(process, remoteText, 0, MemRelease);
            CloseHandle(process);
        }
    }
}
