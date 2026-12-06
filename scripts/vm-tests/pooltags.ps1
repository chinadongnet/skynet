# Shows how many pool allocations the driver currently holds, per pool tag.
# Works without a kernel debugger: it reads the system pool tag table
# (NtQuerySystemInformation, SystemPoolTagInformation), the same data poolmon
# shows. Useful to find out WHAT is still allocated before the driver is
# unloaded - with Driver Verifier on, an allocation that is still there at
# unload is bug check 0xC4 (parameter 1 = 0x62).
#
#   . .\pooltags.ps1 ; Get-SkPoolTags | Format-Table
#   powershell -ExecutionPolicy Bypass -File .\pooltags.ps1
#
# Tags (driver\skynet\skynet.h):
#   SkEv events   SkPn pended connections   SkCa verdict cache   SkFl flows
#   SkRd redirect (app list + redirect contexts handed to WFP)   SkIn injection
#
# NOTE: keep this file ASCII-only.

if (-not ('SkPoolTags' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public class SkPoolTagInfo {
    public string Tag;
    public long Allocs;
    public long Frees;
    public long Live;
    public long Bytes;
}

public static class SkPoolTags {
    [DllImport("ntdll.dll")]
    static extern int NtQuerySystemInformation(int cls, IntPtr buffer, int length, out int returned);

    public static List<SkPoolTagInfo> Query(string prefix) {
        const int SystemPoolTagInformation = 22;
        int size = 1 << 20;
        for (int attempt = 0; attempt < 6; attempt++) {
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try {
                int returned;
                int status = NtQuerySystemInformation(SystemPoolTagInformation, buffer, size, out returned);
                if (status == unchecked((int)0xC0000004)) {   // STATUS_INFO_LENGTH_MISMATCH
                    size = Math.Max(size * 2, returned + 65536);
                    continue;
                }
                if (status < 0) {
                    throw new InvalidOperationException("NtQuerySystemInformation failed: 0x" + status.ToString("X8"));
                }
                var result = new List<SkPoolTagInfo>();
                int count = Marshal.ReadInt32(buffer);
                // SYSTEM_POOLTAG on x64: tag(4) pagedAllocs(4) pagedFrees(4) pad(4) pagedUsed(8)
                //                        nonPagedAllocs(4) nonPagedFrees(4) nonPagedUsed(8) = 40 bytes
                for (int i = 0; i < count; i++) {
                    IntPtr entry = IntPtr.Add(buffer, 8 + i * 40);
                    byte[] raw = new byte[4];
                    Marshal.Copy(entry, raw, 0, 4);
                    char[] chars = new char[4];
                    for (int c = 0; c < 4; c++) { chars[c] = (raw[c] >= 32 && raw[c] < 127) ? (char)raw[c] : '.'; }
                    string tag = new string(chars);
                    if (!tag.StartsWith(prefix, StringComparison.Ordinal)) { continue; }
                    long pagedAllocs = (uint)Marshal.ReadInt32(entry, 4);
                    long pagedFrees = (uint)Marshal.ReadInt32(entry, 8);
                    long pagedUsed = Marshal.ReadInt64(entry, 16);
                    long nonPagedAllocs = (uint)Marshal.ReadInt32(entry, 24);
                    long nonPagedFrees = (uint)Marshal.ReadInt32(entry, 28);
                    long nonPagedUsed = Marshal.ReadInt64(entry, 32);
                    var info = new SkPoolTagInfo();
                    info.Tag = tag;
                    info.Allocs = pagedAllocs + nonPagedAllocs;
                    info.Frees = pagedFrees + nonPagedFrees;
                    info.Live = info.Allocs - info.Frees;
                    info.Bytes = pagedUsed + nonPagedUsed;
                    result.Add(info);
                }
                return result;
            } finally {
                Marshal.FreeHGlobal(buffer);
            }
        }
        throw new InvalidOperationException("pool tag table keeps growing");
    }
}
'@
}

function Get-SkPoolTags {
    param([string]$Prefix = 'Sk')
    $known = @('SkEv', 'SkPn', 'SkCa', 'SkFl', 'SkRd', 'SkIn')
    [SkPoolTags]::Query($Prefix) | Where-Object { $known -contains $_.Tag } | Sort-Object Tag
}

# One line, for logs: "SkCa=3 SkFl=12 ..." (live allocations per tag).
function Get-SkPoolLine {
    $tags = @(Get-SkPoolTags)
    if ($tags.Count -eq 0) { return '(no Skynet pool tags in the table)' }
    ($tags | ForEach-Object { "$($_.Tag)=$($_.Live)" }) -join ' '
}

if ($MyInvocation.InvocationName -ne '.') {
    Get-SkPoolTags | Format-Table Tag, Live, Bytes, Allocs, Frees -AutoSize
}
