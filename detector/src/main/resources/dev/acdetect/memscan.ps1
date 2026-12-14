# Searches committed, readable memory of the given processes for strings (ASCII/UTF-8 and UTF-16LE),
# the same thing System Informer does in Process -> Memory -> Strings. Read-only (PROCESS_VM_READ).
# Output: "HIT<TAB>pid<TAB>encoding<TAB>0xaddress<TAB>patternIndex" and "SCANNED<TAB>pid<TAB>bytes" / "ERROR<TAB>pid<TAB>msg"
param([string] $Pids, [string] $PatternsFile)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class AcdMemScan {
    [StructLayout(LayoutKind.Sequential)]
    public struct MBI {
        public IntPtr BaseAddress; public IntPtr AllocationBase; public uint AllocationProtect; public ushort PartitionId;
        public IntPtr RegionSize; public uint State; public uint Protect; public uint Type;
    }
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MBI mbi, IntPtr len);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);

    const uint MEM_COMMIT = 0x1000, PAGE_GUARD = 0x100, PAGE_NOACCESS = 0x01;
    const uint READABLE = 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80;

    public static List<string> Scan(int pid, string[] patterns) {
        var output = new List<string>();
        var pats = new List<Tuple<byte[], int, string>>();
        for (int i = 0; i < patterns.Length; i++) {
            pats.Add(Tuple.Create(Encoding.UTF8.GetBytes(patterns[i]), i, "ascii"));
            pats.Add(Tuple.Create(Encoding.Unicode.GetBytes(patterns[i]), i, "utf16"));
        }
        var byFirst = new List<Tuple<byte[], int, string>>[256];
        int maxLen = 1;
        foreach (var p in pats) {
            int b = p.Item1[0];
            if (byFirst[b] == null) byFirst[b] = new List<Tuple<byte[], int, string>>();
            byFirst[b].Add(p);
            if (p.Item1.Length > maxLen) maxLen = p.Item1.Length;
        }
        var found = new HashSet<string>();
        IntPtr h = OpenProcess(0x0400 | 0x0010, false, pid);
        if (h == IntPtr.Zero) { output.Add("ERROR\t" + pid + "\tOpenProcess failed: " + Marshal.GetLastWin32Error()); return output; }
        long scanned = 0;
        try {
            long addr = 0;
            const int CHUNK = 4 * 1024 * 1024;
            byte[] buf = new byte[CHUNK + maxLen];
            MBI m;
            while (VirtualQueryEx(h, new IntPtr(addr), out m, new IntPtr(Marshal.SizeOf(typeof(MBI)))) != IntPtr.Zero) {
                long baseAddr = m.BaseAddress.ToInt64(), size = m.RegionSize.ToInt64();
                if (size <= 0) break;
                if (m.State == MEM_COMMIT && (m.Protect & READABLE) != 0 && (m.Protect & PAGE_GUARD) == 0 && m.Protect != PAGE_NOACCESS) {
                    for (long off = 0; off < size; off += CHUNK) {
                        long want = Math.Min(CHUNK + maxLen - 1, size - off);
                        IntPtr read;
                        if (!ReadProcessMemory(h, new IntPtr(baseAddr + off), buf, new IntPtr(want), out read)) continue;
                        int n = (int) read.ToInt64();
                        scanned += Math.Min(n, CHUNK);
                        for (int i = 0; i < n; i++) {
                            var cands = byFirst[buf[i]];
                            if (cands == null) continue;
                            foreach (var p in cands) {
                                byte[] pb = p.Item1;
                                if (i + pb.Length > n) continue;
                                int k = 1;
                                while (k < pb.Length && buf[i + k] == pb[k]) k++;
                                if (k != pb.Length) continue;
                                string key = p.Item2 + "/" + p.Item3;
                                if (found.Add(key)) output.Add("HIT\t" + pid + "\t" + p.Item3 + "\t0x" + (baseAddr + off + i).ToString("X") + "\t" + p.Item2);
                            }
                        }
                    }
                }
                addr = baseAddr + size;
            }
        } finally { CloseHandle(h); }
        output.Add("SCANNED\t" + pid + "\t" + scanned);
        return output;
    }
}
'@
$patterns = [IO.File]::ReadAllLines($PatternsFile, [Text.Encoding]::UTF8)
foreach ($p in ($Pids -split ',')) {
    if (-not $p) { continue }
    try { [AcdMemScan]::Scan([int]$p, $patterns) | ForEach-Object { Write-Output $_ } }
    catch { Write-Output ("ERROR`t" + $p + "`t" + $_.Exception.Message) }
}
