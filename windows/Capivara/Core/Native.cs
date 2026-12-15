using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Capivara;

internal static class Native
{
    // ---- Lixeira e operações de arquivo -------------------------------------------------------

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SHFILEOPSTRUCT
    {
        public IntPtr hwnd;
        public uint wFunc;
        public string pFrom;
        public string? pTo;
        public ushort fFlags;
        public int fAnyOperationsAborted;
        public IntPtr hNameMappings;
        public string? lpszProgressTitle;
    }

    public const uint FO_DELETE = 3;
    public const ushort FOF_SILENT = 0x0004;
    public const ushort FOF_NOCONFIRMATION = 0x0010;
    public const ushort FOF_ALLOWUNDO = 0x0040;
    public const ushort FOF_NOERRORUI = 0x0400;
    public const ushort FOF_WANTNUKEWARNING = 0x4000;

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    public static extern int SHFileOperation(ref SHFILEOPSTRUCT op);

    [StructLayout(LayoutKind.Sequential)]
    public struct SHQUERYRBINFO
    {
        public int cbSize;
        public long i64Size;
        public long i64NumItems;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    public static extern int SHQueryRecycleBin(string? pszRootPath, ref SHQUERYRBINFO info);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    public static extern int SHEmptyRecycleBin(IntPtr hwnd, string? pszRootPath, uint dwFlags);

    public static (long size, long items)? RecycleBinInfo()
    {
        var info = new SHQUERYRBINFO { cbSize = Marshal.SizeOf<SHQUERYRBINFO>() };
        return SHQueryRecycleBin(null, ref info) == 0 ? (info.i64Size, info.i64NumItems) : null;
    }

    // ---- Pastas conhecidas --------------------------------------------------------------------

    [DllImport("shell32.dll")]
    static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid rfid, uint flags, IntPtr token, out IntPtr path);

    public static string? KnownFolder(Guid id)
    {
        try
        {
            if (SHGetKnownFolderPath(id, 0, IntPtr.Zero, out var p) != 0) return null;
            try { return Marshal.PtrToStringUni(p); }
            finally { Marshal.FreeCoTaskMem(p); }
        }
        catch { return null; }
    }

    // ---- Processos ---------------------------------------------------------------------------

    const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder name, ref int size);

    public static string? ProcessPath(int pid)
    {
        var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString(0, size) : null;
        }
        finally { CloseHandle(h); }
    }

    [DllImport("kernel32.dll")]
    public static extern bool AttachConsole(int pid);

    // ---- Dispositivos (\Device\HarddiskVolumeN -> C:) ------------------------------------------

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint QueryDosDevice(string? device, StringBuilder target, int max);

    public static Dictionary<string, string> DeviceMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in System.IO.DriveInfo.GetDrives())
        {
            var letter = d.Name.TrimEnd('\\');
            var sb = new StringBuilder(512);
            if (QueryDosDevice(letter, sb, sb.Capacity) > 0) map[sb.ToString()] = letter;
        }
        return map;
    }

    // ---- Conexões TCP por processo ------------------------------------------------------------

    [DllImport("iphlpapi.dll", SetLastError = true)]
    static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    public sealed record TcpConn(int Pid, string Local, int LocalPort, string Remote, int RemotePort, int State);

    public const int TCP_LISTEN = 2;
    public const int TCP_ESTABLISHED = 5;

    public static List<TcpConn> TcpConnections()
    {
        var list = new List<TcpConn>();
        Read(2, list);
        Read(23, list);
        return list;
    }

    static int Port(uint raw) => (int)(((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF));

    static void Read(int af, List<TcpConn> list)
    {
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, 5, 0);
        if (size <= 0) return;
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buf, ref size, false, af, 5, 0) != 0) return;
            int n = Marshal.ReadInt32(buf);
            if (af == 2)
            {
                const int rowSize = 24;
                for (int i = 0; i < n; i++)
                {
                    var row = buf + 4 + i * rowSize;
                    int state = Marshal.ReadInt32(row, 0);
                    uint la = (uint)Marshal.ReadInt32(row, 4);
                    uint lp = (uint)Marshal.ReadInt32(row, 8);
                    uint ra = (uint)Marshal.ReadInt32(row, 12);
                    uint rp = (uint)Marshal.ReadInt32(row, 16);
                    int pid = Marshal.ReadInt32(row, 20);
                    list.Add(new TcpConn(pid, new System.Net.IPAddress(la).ToString(), Port(lp),
                                         new System.Net.IPAddress(ra).ToString(), Port(rp), state));
                }
            }
            else
            {
                const int rowSize = 56;
                for (int i = 0; i < n; i++)
                {
                    var row = buf + 4 + i * rowSize;
                    var lb = new byte[16];
                    var rb = new byte[16];
                    Marshal.Copy(row, lb, 0, 16);
                    uint lp = (uint)Marshal.ReadInt32(row, 20);
                    Marshal.Copy(row + 24, rb, 0, 16);
                    uint rp = (uint)Marshal.ReadInt32(row, 44);
                    int state = Marshal.ReadInt32(row, 48);
                    int pid = Marshal.ReadInt32(row, 52);
                    list.Add(new TcpConn(pid, new System.Net.IPAddress(lb).ToString(), Port(lp),
                                         new System.Net.IPAddress(rb).ToString(), Port(rp), state));
                }
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    // ---- Assinatura digital (Authenticode) ----------------------------------------------------

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    static extern int WinVerifyTrust(IntPtr hwnd, [In] ref Guid action, IntPtr data);

    static readonly Guid VerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    /// 0 = assinatura válida; outros valores = HRESULT do WinVerifyTrust.
    public static int VerifyFile(string path)
    {
        var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = path };
        IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        IntPtr pData = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_DATA>());
        Marshal.StructureToPtr(fileInfo, pFile, false);
        try
        {
            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = 2,            // WTD_UI_NONE
                fdwRevocationChecks = 0,   // WTD_REVOKE_NONE
                dwUnionChoice = 1,         // WTD_CHOICE_FILE
                pFile = pFile,
                dwStateAction = 1,         // WTD_STATEACTION_VERIFY
                dwProvFlags = 0x10 | 0x1000, // sem checagem de revogação, só cache (não acessa a rede)
            };
            Marshal.StructureToPtr(data, pData, false);
            var g = VerifyV2;
            int r = WinVerifyTrust(new IntPtr(-1), ref g, pData);
            data = Marshal.PtrToStructure<WINTRUST_DATA>(pData);
            data.dwStateAction = 2; // WTD_STATEACTION_CLOSE
            Marshal.StructureToPtr(data, pData, false);
            WinVerifyTrust(new IntPtr(-1), ref g, pData);
            return r;
        }
        finally
        {
            Marshal.DestroyStructure<WINTRUST_FILE_INFO>(pFile);
            Marshal.FreeHGlobal(pFile);
            Marshal.FreeHGlobal(pData);
        }
    }

    // ---- Identidade do arquivo (para não contar links físicos como cópias) --------------------

    [StructLayout(LayoutKind.Sequential)]
    struct BY_HANDLE_FILE_INFORMATION
    {
        public uint dwFileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
        public uint dwVolumeSerialNumber;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint nNumberOfLinks;
        public uint nFileIndexHigh;
        public uint nFileIndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetLongPathName(string shortPath, System.Text.StringBuilder longPath, uint size);

    /// Converte nomes curtos do DOS (C:\Users\FULANO~1) para o nome completo.
    public static string LongPath(string path)
    {
        try
        {
            var sb = new System.Text.StringBuilder(1024);
            var n = GetLongPathName(path, sb, (uint)sb.Capacity);
            return n > 0 && n < sb.Capacity ? sb.ToString() : path;
        }
        catch { return path; }
    }

    /// (id único do arquivo no volume, número de links físicos)
    public static (string id, uint links)? FileIdentity(SafeFileHandle h)
    {
        if (!GetFileInformationByHandle(h, out var i)) return null;
        return ($"{i.dwVolumeSerialNumber:X}:{i.nFileIndexHigh:X}:{i.nFileIndexLow:X}", i.nNumberOfLinks);
    }
}
