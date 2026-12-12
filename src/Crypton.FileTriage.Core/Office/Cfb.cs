using System.Buffers.Binary;
using System.Text;

namespace Crypton.FileTriage.Office;

public sealed class CfbEntry
{
    public int Id { get; init; }
    public string Name { get; init; } = "";
    public int Type { get; init; } // 1 depo, 2 akış, 5 kök
    public int Left { get; init; }
    public int Right { get; init; }
    public int Child { get; init; }
    public uint Start { get; init; }
    public long Size { get; init; }
    public string Path { get; set; } = "";
    public CfbEntry? Parent { get; set; }
    public bool IsStorage => Type is 1 or 5;
    public bool IsStream => Type == 2;
}

public sealed class CfbException(string m) : Exception(m);

/// <summary>
/// Asgari OLE bileşik dosya (Compound File Binary, MS-CFB) okuyucu. Yalnızca okuma; bellekte çalışır.
/// Döngülü/bozuk FAT zincirlerine karşı sınırlar uygular. Desteklenmeyenler: 4096 bayt dışı sektör boyutu doğrulaması, işlem kayıtları.
/// </summary>
public sealed class Cfb
{
    private const uint EndOfChain = 0xFFFFFFFE, FreeSect = 0xFFFFFFFF;
    private readonly byte[] _d;
    private readonly int _sec;
    private readonly int _mini;
    private readonly uint _cutoff;
    private readonly uint[] _fat;
    private readonly uint[] _minifat;
    private readonly byte[] _ministream;
    public List<CfbEntry> Entries { get; } = new();

    public static readonly byte[] Signature = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };

    public Cfb(byte[] data)
    {
        _d = data;
        if (data.Length < 512 || !data.AsSpan(0, 8).SequenceEqual(Signature)) throw new CfbException("OLE imzası yok.");
        var shift = U16(0x1E);
        if (shift is not (9 or 12)) throw new CfbException("Geçersiz sektör boyutu.");
        _sec = 1 << shift;
        _mini = 1 << U16(0x20);
        var numFat = U32(0x2C);
        var firstDir = U32(0x30);
        _cutoff = U32(0x38);
        var firstMiniFat = U32(0x3C);
        var firstDifat = U32(0x44);
        var numDifat = U32(0x48);

        // DIFAT → FAT sektör listesi
        var fatSectors = new List<uint>();
        for (var i = 0; i < 109 && fatSectors.Count < numFat; i++)
        {
            var s = U32(0x4C + i * 4);
            if (s < 0xFFFFFFFA) fatSectors.Add(s);
        }
        var difat = firstDifat;
        for (var k = 0; k < numDifat && difat < 0xFFFFFFFA && k < 10000; k++)
        {
            var off = SectorOffset(difat);
            var per = _sec / 4 - 1;
            for (var i = 0; i < per && fatSectors.Count < numFat; i++)
            {
                var s = U32At(off + i * 4);
                if (s < 0xFFFFFFFA) fatSectors.Add(s);
            }
            difat = U32At(off + per * 4);
        }
        var fat = new List<uint>();
        foreach (var fs in fatSectors)
        {
            var off = SectorOffset(fs);
            for (var i = 0; i < _sec / 4; i++) fat.Add(U32At(off + i * 4));
        }
        _fat = fat.ToArray();

        var dir = ReadChain(firstDir, long.MaxValue);
        for (var i = 0; i * 128 + 128 <= dir.Length && i < 100_000; i++)
        {
            var o = i * 128;
            var nameLen = BinaryPrimitives.ReadUInt16LittleEndian(dir.AsSpan(o + 64));
            var type = dir[o + 66];
            if (type == 0) { Entries.Add(new CfbEntry { Id = i, Type = 0, Left = -1, Right = -1, Child = -1 }); continue; }
            var name = nameLen >= 2 && nameLen <= 64 ? Encoding.Unicode.GetString(dir, o, nameLen - 2) : "";
            Entries.Add(new CfbEntry
            {
                Id = i,
                Name = name,
                Type = type,
                Left = (int)BinaryPrimitives.ReadUInt32LittleEndian(dir.AsSpan(o + 68)),
                Right = (int)BinaryPrimitives.ReadUInt32LittleEndian(dir.AsSpan(o + 72)),
                Child = (int)BinaryPrimitives.ReadUInt32LittleEndian(dir.AsSpan(o + 76)),
                Start = BinaryPrimitives.ReadUInt32LittleEndian(dir.AsSpan(o + 116)),
                Size = (long)(_sec == 512 ? BinaryPrimitives.ReadUInt32LittleEndian(dir.AsSpan(o + 120)) : BinaryPrimitives.ReadUInt64LittleEndian(dir.AsSpan(o + 120))),
            });
        }
        if (Entries.Count == 0 || Entries[0].Type != 5) throw new CfbException("Kök dizin girdisi yok.");
        BuildPaths();

        var root = Entries[0];
        _ministream = root.Start < 0xFFFFFFFA ? ReadChain(root.Start, root.Size) : Array.Empty<byte>();
        var mf = firstMiniFat < 0xFFFFFFFA ? ReadChain(firstMiniFat, long.MaxValue) : Array.Empty<byte>();
        _minifat = new uint[mf.Length / 4];
        for (var i = 0; i < _minifat.Length; i++) _minifat[i] = BinaryPrimitives.ReadUInt32LittleEndian(mf.AsSpan(i * 4));
    }

    private void BuildPaths()
    {
        var visited = new HashSet<int>();
        void Children(CfbEntry storage, int id, int depth)
        {
            if (id < 0 || id >= Entries.Count || depth > 64 || !visited.Add(id)) return;
            var e = Entries[id];
            Children(storage, e.Left, depth + 1);
            e.Parent = storage;
            e.Path = storage.Type == 5 ? e.Name : storage.Path + "/" + e.Name;
            if (e.IsStorage) Children(e, e.Child, 0);
            Children(storage, e.Right, depth + 1);
        }
        visited.Add(0);
        Children(Entries[0], Entries[0].Child, 0);
    }

    public IEnumerable<CfbEntry> Streams => Entries.Where(e => e.IsStream && e.Parent != null);
    public IEnumerable<CfbEntry> Storages => Entries.Where(e => e.Type == 1 && e.Parent != null);

    public IEnumerable<CfbEntry> ChildrenOf(CfbEntry storage) => Entries.Where(e => e.Parent == storage);

    public CfbEntry? Find(string path) => Entries.FirstOrDefault(e => e.Parent != null && string.Equals(e.Path, path, StringComparison.OrdinalIgnoreCase));

    public byte[] Read(CfbEntry e)
    {
        if (!e.IsStream) throw new CfbException("Akış değil.");
        if (e.Size < _cutoff) return ReadMini(e.Start, e.Size);
        return ReadChain(e.Start, e.Size);
    }

    private byte[] ReadChain(uint start, long size)
    {
        using var ms = new MemoryStream();
        var s = start;
        var guard = 0;
        while (s != EndOfChain && s != FreeSect && s < _fatLen && guard++ < 1_000_000)
        {
            var off = SectorOffset(s);
            var n = (int)Math.Min(_sec, _d.Length - off);
            if (n <= 0) break;
            ms.Write(_d, (int)off, n);
            if (ms.Length >= size) break;
            s = _fat![s];
        }
        var arr = ms.ToArray();
        return size < arr.Length ? arr[..(int)size] : arr;
    }

    private uint _fatLen => _fat == null ? uint.MaxValue : (uint)_fat.Length;

    private byte[] ReadMini(uint start, long size)
    {
        using var ms = new MemoryStream();
        var s = start;
        var guard = 0;
        while (s < _minifat.Length && guard++ < 1_000_000 && ms.Length < size)
        {
            var off = (long)s * _mini;
            if (off + _mini > _ministream.Length) break;
            ms.Write(_ministream, (int)off, _mini);
            s = _minifat[s];
        }
        var arr = ms.ToArray();
        return size < arr.Length ? arr[..(int)size] : arr;
    }

    private long SectorOffset(uint s)
    {
        var off = (long)(s + 1) * _sec;
        if (off >= _d.Length) throw new CfbException("Sektör dosya dışında.");
        return off;
    }

    private ushort U16(int o) => BinaryPrimitives.ReadUInt16LittleEndian(_d.AsSpan(o));
    private uint U32(int o) => BinaryPrimitives.ReadUInt32LittleEndian(_d.AsSpan(o));
    private uint U32At(long o) => o + 4 <= _d.Length ? BinaryPrimitives.ReadUInt32LittleEndian(_d.AsSpan((int)o)) : FreeSect;
}
