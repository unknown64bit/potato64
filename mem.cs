using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;

public class Potato
{
    public struct Vector3
    {
        public float X;
        public float Y;
        public float Z;

        public Vector3(float x, float y, float z)
        {
            X = x;
            Y = y;
            Z = z;
        }
    }

    private Process proc;

    [DllImport("Kernel32.dll")]
    private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, [Out] byte[] lpBuffer, int nSize, IntPtr lpNumberOfBytesRead);

    [DllImport("kernel32.dll")]
    private static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, int size, IntPtr lpNumberOfBytesWritten);

    [DllImport("kernel32.dll")]
    private static extern IntPtr CreateFile(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsWow64Process(IntPtr hProcess, out bool wow64Process);

    public Potato(string procName)
    {
        proc = SetProcess(procName);
    }

    public Process GetProcess()
    {
        return proc;
    }

    public Process SetProcess(string procName)
    {
        Process[] processes = Process.GetProcessesByName(procName);
        if (processes.Length == 0)
        {
            throw new InvalidOperationException("Process was not found, are you using the correct bit version and have no miss-spellings?");
        }
        proc = processes[0];
        return proc;
    }

    private bool IsTarget32Bit()
    {
        if (!Environment.Is64BitOperatingSystem)
        {
            return true;
        }
        IsWow64Process(proc.Handle, out bool isWow64);
        return isWow64;
    }

    public IntPtr GetModuleBase(string moduleName)
    {
        if (string.IsNullOrEmpty(moduleName))
        {
            throw new InvalidOperationException("moduleName was either null or empty.");
        }
        if (proc == null)
        {
            throw new InvalidOperationException("process is invalid, check your init.");
        }
        try
        {
            if (moduleName.Contains(".exe") && proc.MainModule != null)
            {
                return proc.MainModule.BaseAddress;
            }
            foreach (ProcessModule module in proc.Modules)
            {
                if (module.ModuleName == moduleName)
                {
                    return module.BaseAddress;
                }
            }
        }
        catch (Exception)
        {
            throw new InvalidOperationException("Failed to find the specified module, search string might have miss-spellings.");
        }
        return IntPtr.Zero;
    }

    public IntPtr ReadPointer(IntPtr addy)
    {
        if (IsTarget32Bit())
        {
            byte[] array = new byte[4];
            ReadProcessMemory(proc.Handle, addy, array, 4, IntPtr.Zero);
            return (IntPtr)BitConverter.ToUInt32(array, 0);
        }
        else
        {
            byte[] array = new byte[8];
            ReadProcessMemory(proc.Handle, addy, array, 8, IntPtr.Zero);
            return (IntPtr)BitConverter.ToInt64(array, 0);
        }
    }

    public IntPtr ReadPointer(IntPtr addy, int offset)
    {
        return ReadPointer(addy) + offset;
    }

    public IntPtr ReadPointer(IntPtr addy, params int[] offsets)
    {
        IntPtr intPtr = ReadPointer(addy);
        if (offsets == null || offsets.Length == 0)
        {
            return intPtr;
        }

        for (int i = 0; i < offsets.Length - 1; i++)
        {
            intPtr = ReadPointer(intPtr + offsets[i]);
        }

        return intPtr + offsets[offsets.Length - 1];
    }

    public bool WritePointer(IntPtr address, IntPtr value)
    {
        byte[] array = IsTarget32Bit()
            ? BitConverter.GetBytes((uint)value.ToInt64())
            : BitConverter.GetBytes(value.ToInt64());
        return WriteProcessMemory(proc.Handle, address, array, array.Length, IntPtr.Zero);
    }

    public byte[] ReadBytes(IntPtr addy, int bytes)
    {
        byte[] array = new byte[bytes];
        ReadProcessMemory(proc.Handle, addy, array, array.Length, IntPtr.Zero);
        return array;
    }

    public byte[] ReadBytes(IntPtr addy, int offset, int bytes)
    {
        byte[] array = new byte[bytes];
        ReadProcessMemory(proc.Handle, addy + offset, array, array.Length, IntPtr.Zero);
        return array;
    }

    public int ReadInt(IntPtr address)
    {
        return BitConverter.ToInt32(ReadBytes(address, 4), 0);
    }

    public int ReadInt(IntPtr address, int offset)
    {
        return BitConverter.ToInt32(ReadBytes(address + offset, 4), 0);
    }

    public float ReadFloat(IntPtr address)
    {
        return BitConverter.ToSingle(ReadBytes(address, 4), 0);
    }

    public float ReadFloat(IntPtr address, int offset)
    {
        return BitConverter.ToSingle(ReadBytes(address + offset, 4), 0);
    }

    public Vector3 ReadVec(IntPtr address)
    {
        byte[] value = ReadBytes(address, 12);
        return new Vector3
        {
            X = BitConverter.ToSingle(value, 0),
            Y = BitConverter.ToSingle(value, 4),
            Z = BitConverter.ToSingle(value, 8)
        };
    }

    public Vector3 ReadVec(IntPtr address, int offset)
    {
        byte[] value = ReadBytes(address + offset, 12);
        return new Vector3
        {
            X = BitConverter.ToSingle(value, 0),
            Y = BitConverter.ToSingle(value, 4),
            Z = BitConverter.ToSingle(value, 8)
        };
    }

    public short ReadShort(IntPtr address)
    {
        return BitConverter.ToInt16(ReadBytes(address, 2), 0);
    }

    public short ReadShort(IntPtr address, int offset)
    {
        return BitConverter.ToInt16(ReadBytes(address + offset, 2), 0);
    }

    public ushort ReadUShort(IntPtr address)
    {
        return BitConverter.ToUInt16(ReadBytes(address, 2), 0);
    }

    public ushort ReadUShort(IntPtr address, int offset)
    {
        return BitConverter.ToUInt16(ReadBytes(address + offset, 2), 0);
    }

    public uint ReadUInt(IntPtr address)
    {
        return BitConverter.ToUInt32(ReadBytes(address, 4), 0);
    }

    public uint ReadUInt(IntPtr address, int offset)
    {
        return BitConverter.ToUInt32(ReadBytes(address + offset, 4), 0);
    }

    public float[] ReadMatrix(IntPtr address)
    {
        byte[] value = ReadBytes(address, 64);
        float[] array = new float[16];
        for (int i = 0; i < 16; i++)
        {
            array[i] = BitConverter.ToSingle(value, i * 4);
        }
        return array;
    }

    public bool WriteBytes(IntPtr address, byte[] newbytes)
    {
        return WriteProcessMemory(proc.Handle, address, newbytes, newbytes.Length, IntPtr.Zero);
    }

    public bool WriteBytes(IntPtr address, int offset, byte[] newbytes)
    {
        return WriteProcessMemory(proc.Handle, address + offset, newbytes, newbytes.Length, IntPtr.Zero);
    }

    public bool WriteInt(IntPtr address, int value)
    {
        return WriteBytes(address, BitConverter.GetBytes(value));
    }

    public bool WriteInt(IntPtr address, int offset, int value)
    {
        return WriteBytes(address + offset, BitConverter.GetBytes(value));
    }

    public bool WriteShort(IntPtr address, short value)
    {
        return WriteBytes(address, BitConverter.GetBytes(value));
    }

    public bool WriteShort(IntPtr address, int offset, short value)
    {
        return WriteBytes(address + offset, BitConverter.GetBytes(value));
    }

    public bool WriteUShort(IntPtr address, ushort value)
    {
        return WriteBytes(address, BitConverter.GetBytes(value));
    }

    public bool WriteUShort(IntPtr address, int offset, ushort value)
    {
        return WriteBytes(address + offset, BitConverter.GetBytes(value));
    }

    public bool WriteUInt(IntPtr address, uint value)
    {
        return WriteBytes(address, BitConverter.GetBytes(value));
    }

    public bool WriteUInt(IntPtr address, int offset, uint value)
    {
        return WriteBytes(address + offset, BitConverter.GetBytes(value));
    }

    public bool WriteVec(IntPtr address, Vector3 value)
    {
        byte[] array = new byte[12];
        byte[] bytes = BitConverter.GetBytes(value.X);
        byte[] bytes2 = BitConverter.GetBytes(value.Y);
        byte[] bytes3 = BitConverter.GetBytes(value.Z);
        bytes.CopyTo(array, 0);
        bytes2.CopyTo(array, 4);
        bytes3.CopyTo(array, 8);
        return WriteBytes(address, array);
    }

    public bool WriteVec(IntPtr address, int offset, Vector3 value)
    {
        byte[] array = new byte[12];
        byte[] bytes = BitConverter.GetBytes(value.X);
        byte[] bytes2 = BitConverter.GetBytes(value.Y);
        byte[] bytes3 = BitConverter.GetBytes(value.Z);
        bytes.CopyTo(array, 0);
        bytes2.CopyTo(array, 4);
        bytes3.CopyTo(array, 8);
        return WriteBytes(address + offset, array);
    }

    public bool Nop(IntPtr address, int length)
    {
        byte[] array = new byte[length];
        for (int i = 0; i < length; i++)
        {
            array[i] = 144;
        }
        return WriteBytes(address, array);
    }

    public IntPtr ScanForBytes32(string moduleName, string needle)
    {
        ProcessModule processModule = proc.Modules.OfType<ProcessModule>().FirstOrDefault((ProcessModule x) => x.ModuleName == moduleName);
        if (processModule == null)
        {
            throw new InvalidOperationException("module was not found. Check your module name.");
        }
        byte[] needle2 = (from b in needle.Split(new char[1] { ' ' })
                          select Convert.ToByte(b, 16)).ToArray();
        if (processModule.FileName == null)
        {
            throw new InvalidOperationException("module filename was null.");
        }
        byte[] array;
        using (FileStream fileStream = new FileStream(processModule.FileName, FileMode.Open, FileAccess.Read))
        {
            array = new byte[fileStream.Length];
            fileStream.Read(array, 0, (int)fileStream.Length);
        }
        return (IntPtr)ScanForBytes32(array, needle2);
    }

    public int ScanForBytes32(byte[] haystack, byte[] needle)
    {
        for (int i = 0; i < haystack.Length - needle.Length; i++)
        {
            bool flag = true;
            for (int j = 0; j < needle.Length; j++)
            {
                if (haystack[i + j] != needle[j])
                {
                    flag = false;
                    break;
                }
            }
            if (flag)
            {
                return i;
            }
        }
        return -1;
    }
}
