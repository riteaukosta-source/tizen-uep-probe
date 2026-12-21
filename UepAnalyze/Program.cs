using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

internal static class UepAnalyze
{
    private const long PhysToVirt = 0xA0000000;
    private const int ProtRead = 1;
    private const int MapShared = 1;
    private const int SysMmap2Arm = 192;
    private const long BaseVirt = 0xC0973718;

    private static int Main(string[] args)
    {
        try
        {
            Range code = ReadIoMemRange("Kernel code");
            int device = Open("/dev/sdp_hwmem", 0);
            if (device < 0) device = Open("/dev/sdp_hwmem", 2);
            if (device < 0) throw new Win32Exception(Marshal.GetLastWin32Error(), "open /dev/sdp_hwmem");
            try
            {
                byte[] blob = MapPhysicalRange(device, code, out long blobBase);
                var sites = new List<long>();
                for (int i = 0; i + 8 <= blob.Length; i += 4)
                {
                    uint w = BitConverter.ToUInt32(blob, i);
                    if ((w >> 28) != 0xE || ((w >> 20) & 0x3F) != 0x30) continue;
                    ushort low = (ushort)((w & 0xFFF) | ((w >> 4) & 0xF000));
                    uint rd = (w >> 12) & 0xF;
                    if (low != (ushort)(BaseVirt & 0xFFFF)) continue;
                    for (int j = i + 4; j < i + 48 && j + 4 <= blob.Length; j += 4)
                    {
                        uint m = BitConverter.ToUInt32(blob, j);
                        if ((m >> 28) != 0xE || ((m >> 20) & 0x3F) != 0x34) continue;
                        if (((m >> 12) & 0xF) != rd) continue;
                        ushort high = (ushort)((m & 0xFFF) | ((m >> 4) & 0xF000));
                        if (high == (ushort)((BaseVirt >> 16) & 0xFFFF)) sites.Add((long)i + blobBase);
                        break;
                    }
                }
                Console.WriteLine("SITES {0}", sites.Count);
                foreach (long site in sites)
                {
                    int idx = (int)(site - blobBase);
                    uint w = BitConverter.ToUInt32(blob, idx);
                    uint rd = (w >> 12) & 0xF;
                    string line = "SITE 0x" + site.ToString("x8") + " rd=r" + rd;
                    var parts = new List<string>();
                    for (int j = idx + 4; j < idx + 0x80 && j + 4 <= blob.Length; j += 4)
                    {
                        uint insn = BitConverter.ToUInt32(blob, j);
                        if ((insn >> 28) != 0xE) continue;
                        if (((insn >> 24) & 0xF) != 5) continue;
                        uint rn = (insn >> 16) & 0xF;
                        uint rt = (insn >> 12) & 0xF;
                        if (rn != rd) continue;
                        uint imm = insn & 0xFFF;
                        if (imm != 4) continue;
                        bool load = ((insn >> 20) & 1) == 1;
                        if (load)
                        {
                            bool cmp = false;
                            uint cmpWant = 0xE3500000u | (rt << 16);
                            for (int k = j + 4; k < j + 0x50 && k + 4 <= blob.Length; k += 4)
                            {
                                if (BitConverter.ToUInt32(blob, k) == cmpWant) { cmp = true; break; }
                            }
                            parts.Add("LDR@0x" + (blobBase + j).ToString("x8") + "->r" + rt + (cmp ? "+CMP0" : ""));
                        }
                        else
                        {
                            parts.Add("STR@0x" + (blobBase + j).ToString("x8") + " rt=r" + rt);
                        }
                    }
                    if (parts.Count == 0) parts.Add("no [base+4] access in window");
                    Console.WriteLine(line + " | " + string.Join(" ", parts.ToArray()));
                }
                Console.WriteLine("read-only analysis: nothing was written");
            }
            finally { close(device); }
            return 0;
        }
        catch (Exception e)
        {
            Console.WriteLine("ANALYZE_ERROR " + e.Message);
            return 1;
        }
    }

    private static Range ReadIoMemRange(string label)
    {
        foreach (string line in File.ReadAllLines("/proc/iomem"))
        {
            string trimmed = line.Trim();
            if (!trimmed.EndsWith(": " + label, StringComparison.Ordinal)) continue;
            int dash = trimmed.IndexOf('-');
            int space = trimmed.IndexOf(' ', dash);
            long start = Convert.ToInt64(trimmed.Substring(0, dash), 16);
            long end = Convert.ToInt64(trimmed.Substring(dash + 1, space - dash - 1), 16);
            return new Range { Start = start, End = end };
        }
        throw new InvalidOperationException("no " + label + " range in /proc/iomem");
    }

    private static byte[] MapPhysicalRange(int device, Range range, out long mappedBase)
    {
        mappedBase = range.Start & ~0xFFFL;
        long headSlop = range.Start - mappedBase;
        long size = range.End - range.Start + 1 + headSlop;
        IntPtr mapping = Mmap2(IntPtr.Zero, size, ProtRead, MapShared, device, (uint)(mappedBase >> 12));
        byte[] blob = new byte[size];
        Marshal.Copy(mapping, blob, 0, (int)size);
        munmap(mapping, new UIntPtr((ulong)size));
        return blob;
    }

    private sealed class Range { public long Start; public long End; }

    private static IntPtr Mmap2(IntPtr address, long length, int protection, int flags, int device, uint pageOffset)
    {
        IntPtr mapping = SyscallMmap2(SysMmap2Arm, address, new UIntPtr((ulong)length), protection, flags, device, pageOffset);
        if (mapping == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error(), "mmap2 failed");
        return mapping;
    }

    [DllImport("libc", EntryPoint = "syscall", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    private static extern IntPtr SyscallMmap2(int number, IntPtr address, UIntPtr length, int protection, int flags, int fileDescriptor, uint pageOffset);

    [DllImport("libc", EntryPoint = "munmap", SetLastError = true)]
    private static extern int munmap(IntPtr address, UIntPtr length);

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int Open(string path, int flags);

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int close(int fileDescriptor);
}
