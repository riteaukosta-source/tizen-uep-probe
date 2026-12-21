using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

internal static class UepAnalyze
{
    private const long PhysToVirt = 0xA0000000;
    private const int ProtRead = 1;
    private const int MapShared = 1;
    private const int SysMmap2Arm = 192;
    private const uint PrologueMoveIpSp = 0xE1A0C00D;
    private const long StatusVirt = 0xC097371C;
    private const long StatusPhys = 0x2097371C;
    private const long SitePhys = 0x202A76B0;

    private static long _rodataVirtStart;
    private static long _rodataVirtEnd;
    private static byte[] _rodataBlob;
    private static long _rodataBlobBase;

    private static int Main(string[] args)
    {
        try
        {
            Range code = ReadIoMemRange("Kernel code");
            Range rodata = ReadIoMemRange("Kernel rodata");
            Range data = ReadIoMemRange("Kernel data");
            _rodataVirtStart = rodata.Start + PhysToVirt;
            _rodataVirtEnd = rodata.End + PhysToVirt;
            int device = Open("/dev/sdp_hwmem", 0);
            if (device < 0) device = Open("/dev/sdp_hwmem", 2);
            if (device < 0) throw new Win32Exception(Marshal.GetLastWin32Error(), "open /dev/sdp_hwmem");
            try
            {
                byte[] blob = MapPhysicalRange(device, code, out long blobBase);
                _rodataBlob = MapPhysicalRange(device, rodata, out _rodataBlobBase);

                var sites = new List<long>();
                foreach (long s in FindMovwMovtPairs(blob, blobBase, StatusVirt))
                {
                    Console.WriteLine("XREF phys=0x{0:x8} kind=movwmovt", s);
                    sites.Add(s);
                }
                for (int i = 0; i + 4 <= blob.Length; i += 4)
                {
                    if (BitConverter.ToUInt32(blob, i) == (uint)StatusVirt)
                    {
                        Console.WriteLine("XREF phys=0x{0:x8} kind=literal", blobBase + i);
                        sites.Add(blobBase + i);
                    }
                }
                Console.WriteLine("XREF_TOTAL {0}", sites.Count);

                foreach (long s in sites)
                {
                    Console.WriteLine("---- context around 0x{0:x8}", s);
                    DumpHex(blob, blobBase, s - 0x30, s + 0x30);
                }

                Console.WriteLine("---- neighbors of status word");
                byte[] dataBlob = MapPhysicalRange(device, data, out long dataBase);
                int statusIdx = (int)(StatusPhys - dataBase);
                for (int off = -0x10; off <= 0x10; off += 4)
                {
                    int idx = statusIdx + off;
                    if (idx >= 0 && idx + 4 <= dataBlob.Length)
                        Console.WriteLine("DATA phys=0x{0:x8} value=0x{1:x8}", dataBase + idx, BitConverter.ToUInt32(dataBlob, idx));
                }

                Console.WriteLine("---- function containing site 0x{0:x8}", SitePhys);
                int siteIndex = (int)(SitePhys - blobBase);
                int functionStart = siteIndex;
                while (functionStart > 0 && BitConverter.ToUInt32(blob, functionStart) != PrologueMoveIpSp) functionStart -= 4;
                Console.WriteLine("FUNC_START phys=0x{0:x8}", blobBase + functionStart);
                int functionEnd = Math.Min(functionStart + 0x400, blob.Length);
                ScanMovwMovtTargets(blob, blobBase, functionStart, functionEnd);
                DumpHex(blob, blobBase, blobBase + functionStart, blobBase + functionEnd);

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

    private static void ScanMovwMovtTargets(byte[] blob, long blobBase, int start, int end)
    {
        for (int i = start; i + 8 <= end; i += 4)
        {
            uint w = BitConverter.ToUInt32(blob, i);
            if ((w >> 28) != 0xE || ((w >> 20) & 0x3F) != 0x30) continue;
            ushort low = (ushort)((w & 0xFFF) | ((w >> 4) & 0xF000));
            uint rd = (w >> 12) & 0xF;
            for (int j = i + 4; j < i + 48 && j + 4 <= end; j += 4)
            {
                uint m = BitConverter.ToUInt32(blob, j);
                if ((m >> 28) != 0xE || ((m >> 20) & 0x3F) != 0x34) continue;
                if (((m >> 12) & 0xF) != rd) continue;
                ushort high = (ushort)((m & 0xFFF) | ((m >> 4) & 0xF000));
                long target = ((long)high << 16) | low;
                string note = "";
                if (target >= _rodataVirtStart && target <= _rodataVirtEnd)
                {
                    note = " -> \"" + ReadAscii(_rodataBlob, _rodataBlobBase, target - PhysToVirt) + "\"";
                }
                Console.WriteLine("TARGET code=0x{0:x8} -> virt=0x{1:x8}{2}", blobBase + i, target, note);
                break;
            }
        }
    }

    private static string ReadAscii(byte[] blob, long blobBase, long phys)
    {
        int idx = (int)(phys - blobBase);
        if (idx < 0 || idx >= blob.Length) return "";
        var sb = new StringBuilder();
        for (int k = 0; k < 64 && idx + k < blob.Length; k++)
        {
            byte b = blob[idx + k];
            if (b == 0) break;
            if (b < 0x20 || b > 0x7E) return "";
            sb.Append((char)b);
        }
        return sb.ToString();
    }

    private static void DumpHex(byte[] blob, long blobBase, long fromPhys, long toPhys)
    {
        long a = fromPhys & ~3L;
        if (a < blobBase) a = blobBase;
        long b = toPhys; if (b > blobBase + blob.Length) b = blobBase + blob.Length;
        int n = 0;
        for (long p = a; p + 4 <= b; p += 4)
        {
            uint w = BitConverter.ToUInt32(blob, (int)(p - blobBase));
            if (n % 8 == 0)
            {
                if (n > 0) Console.WriteLine();
                Console.Write("{0:x8}: ", p);
            }
            Console.Write("{0:x8} ", w);
            n++;
        }
        Console.WriteLine();
    }

    private static List<long> FindMovwMovtPairs(byte[] blob, long blobBase, long target)
    {
        var hits = new List<long>();
        ushort lowHalf = (ushort)(target & 0xFFFF);
        ushort highHalf = (ushort)((target >> 16) & 0xFFFF);
        for (int offset = 0; offset + 8 <= blob.Length; offset += 4)
        {
            uint movw = BitConverter.ToUInt32(blob, offset);
            if ((movw >> 28) != 0xE || ((movw >> 20) & 0x3F) != 0x30) continue;
            ushort imm16 = (ushort)((movw & 0xFFF) | ((movw >> 4) & 0xF000));
            if (imm16 != lowHalf) continue;
            uint register = (movw >> 12) & 0xF;
            for (int offset2 = offset; offset2 < offset + 40 && offset2 + 4 <= blob.Length; offset2 += 4)
            {
                uint movt = BitConverter.ToUInt32(blob, offset2);
                if ((movt >> 28) != 0xE || ((movt >> 20) & 0x3F) != 0x34) continue;
                if (((movt >> 12) & 0xF) != register) continue;
                if ((ushort)((movt & 0xFFF) | ((movt >> 4) & 0xF000)) == highHalf) hits.Add(blobBase + offset);
                break;
            }
        }
        return hits.Distinct().ToList();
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
