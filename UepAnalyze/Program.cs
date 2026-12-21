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
    private const long ScanLow = 0xC0973700;
    private const long ScanHigh = 0xC09737FF;

    private static long _rodataBlobBase;
    private static byte[] _rodataBlob;

    private static int Main(string[] args)
    {
        try
        {
            Range code = ReadIoMemRange("Kernel code");
            Range rodata = ReadIoMemRange("Kernel rodata");
            int device = Open("/dev/sdp_hwmem", 0);
            if (device < 0) device = Open("/dev/sdp_hwmem", 2);
            if (device < 0) throw new Win32Exception(Marshal.GetLastWin32Error(), "open /dev/sdp_hwmem");
            try
            {
                byte[] blob = MapPhysicalRange(device, code, out long blobBase);
                _rodataBlob = MapPhysicalRange(device, rodata, out _rodataBlobBase);

                Console.WriteLine("---- rodata strings containing UEP");
                ScanStringsFor("UEP");

                Console.WriteLine("---- xrefs near 0x{0:x8}-0x{1:x8}", ScanLow, ScanHigh);
                var sites = new List<long>();
                for (int i = 0; i + 8 <= blob.Length; i += 4)
                {
                    uint w = BitConverter.ToUInt32(blob, i);
                    if ((w >> 28) != 0xE || ((w >> 20) & 0x3F) != 0x30) continue;
                    ushort low = (ushort)((w & 0xFFF) | ((w >> 4) & 0xF000));
                    uint rd = (w >> 12) & 0xF;
                    for (int j = i + 4; j < i + 48 && j + 4 <= blob.Length; j += 4)
                    {
                        uint m = BitConverter.ToUInt32(blob, j);
                        if ((m >> 28) != 0xE || ((m >> 20) & 0x3F) != 0x34) continue;
                        if (((m >> 12) & 0xF) != rd) continue;
                        ushort high = (ushort)((m & 0xFFF) | ((m >> 4) & 0xF000));
                        long target = ((long)high << 16) | low;
                        if (target >= ScanLow && target <= ScanHigh)
                        {
                            Console.WriteLine("NEARXREF phys=0x{0:x8} -> virt=0x{1:x8} kind=movwmovt", blobBase + i, target);
                            sites.Add(blobBase + i);
                        }
                        break;
                    }
                }
                for (int i = 0; i + 4 <= blob.Length; i += 4)
                {
                    uint w = BitConverter.ToUInt32(blob, i);
                    if (w >= (uint)ScanLow && w <= (uint)ScanHigh)
                    {
                        Console.WriteLine("NEARXREF phys=0x{0:x8} -> virt=0x{1:x8} kind=literal", blobBase + i, w);
                        sites.Add(blobBase + i);
                    }
                }
                Console.WriteLine("NEARXREF_TOTAL {0}", sites.Count);
                foreach (long s in sites)
                {
                    Console.WriteLine("---- context around 0x{0:x8}", s);
                    DumpHex(blob, blobBase, s - 0x30, s + 0x30);
                }

                Console.WriteLine("---- code 0x202a7500-0x202a7630");
                DumpHex(blob, blobBase, 0x202a7500, 0x202a7630);

                Console.WriteLine("---- strings");
                long[] addrs = new long[] { 0xC0826364, 0xC0826280, 0xC0862A4C, 0xC07B1330, 0xC07B1344, 0xC07B1354, 0xC07B1360, 0xC07B1368, 0xC0826968, 0xC0826980, 0xC0826FC0, 0xC0826FDC, 0xC0826FF8, 0xC0827048, 0xC0827028, 0xC0827068, 0xC08270B0, 0xC08270E4, 0xC0827094, 0xC082715C, 0xC08246AF, 0xC0824691, 0xC0826454, 0xC0826948 };
                foreach (long a in addrs) Console.WriteLine("STR virt=0x{0:x8} \"{1}\"", a, ReadAscii(_rodataBlob, _rodataBlobBase, a - PhysToVirt));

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

    private static void ScanStringsFor(string needle)
    {
        byte[] blob = _rodataBlob;
        byte[] n = Encoding.ASCII.GetBytes(needle);
        int lastStart = -1;
        for (int i = 0; i <= blob.Length - n.Length; i++)
        {
            bool ok = true;
            for (int k = 0; k < n.Length; k++) if (blob[i + k] != n[k]) { ok = false; break; }
            if (!ok) continue;
            int start = i;
            while (start > 0 && blob[start - 1] != 0 && blob[start - 1] >= 0x20 && blob[start - 1] < 0x7F) start--;
            if (start == lastStart) continue;
            lastStart = start;
            int end = i;
            while (end < blob.Length && blob[end] != 0 && end - start < 300) end++;
            string s = Encoding.ASCII.GetString(blob, start, end - start);
            Console.WriteLine("STR virt=0x{0:x8} \"{1}\"", _rodataBlobBase + start + PhysToVirt, s);
        }
    }

    private static string ReadAscii(byte[] blob, long blobBase, long phys)
    {
        int idx = (int)(phys - blobBase);
        if (idx < 0 || idx >= blob.Length) return "";
        var sb = new StringBuilder();
        for (int k = 0; k < 96 && idx + k < blob.Length; k++)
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
