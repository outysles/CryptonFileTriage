using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace Crypton.FileTriage.Containers;

public sealed record ArchiveEntry(string Name, long Size, long Compressed, bool Encrypted, string Note);

/// <summary>ZIP ve ISO 9660 içeriğini diske çıkarmadan listeler.</summary>
public static class ArchiveAnalyzer
{
    public const int MaxEntries = 5000;
    private static readonly string[] NestedExts = { "zip", "rar", "7z", "gz", "tgz", "cab", "iso", "img", "vhd", "vhdx", "tar", "ace", "arj" };

    public static List<ArchiveEntry> AnalyzeZip(ZipArchive zip, AnalysisResult res)
    {
        var entries = new List<ArchiveEntry>();
        long total = 0, comp = 0;
        foreach (var e in zip.Entries.Take(MaxEntries))
        {
            var notes = new List<string>();
            var name = e.FullName;
            var ext = FileType.Ext(name);
            if (IsTraversal(name)) notes.Add("yol geçişi");
            if (e.IsEncrypted) notes.Add("şifreli");
            if (FileType.RiskyExts.Contains(ext)) notes.Add("riskli tür");
            if (NestedExts.Contains(ext)) notes.Add("iç içe arşiv");
            foreach (var f in FileType.NameChecks(Path.GetFileName(name))) notes.Add(f.Title.ToLowerInvariant());
            if (!e.IsEncrypted && e.Length > 2 && !FileType.RiskyExts.Contains(ext) && PeekMz(e)) notes.Add("içerik PE (MZ) — uzantı farklı");
            if (e.CompressedLength > 0 && e.Length / Math.Max(1, e.CompressedLength) > 200 && e.Length > 50 * 1024 * 1024) notes.Add("aşırı sıkıştırma oranı");
            total += e.Length;
            comp += e.CompressedLength;
            entries.Add(new ArchiveEntry(name, e.Length, e.CompressedLength, e.IsEncrypted, string.Join(", ", notes)));
        }
        var rep = new StructReport("Arşiv");
        res.Reports.Add(rep);
        rep.Prop("Biçim", "ZIP");
        rep.Prop("Girdi sayısı", zip.Entries.Count + (zip.Entries.Count > MaxEntries ? $" (ilk {MaxEntries} gösteriliyor)" : ""));
        rep.Prop("Toplam açık boyut", AnalysisResult.FormatSize(total));
        rep.Prop("Not", "İçerik diske çıkarılmadı; yalnızca dizin ve ilk baytlar okundu.");
        var t = new StructTable("Girdiler", "Ad", "Boyut", "Sıkıştırılmış", "Şifreli", "Not");
        foreach (var e in entries) t.Add(e.Name, e.Size.ToString("N0"), e.Compressed.ToString("N0"), e.Encrypted ? "Evet" : "", e.Note);
        rep.Tables.Add(t);
        Flag(entries, res);
        if (total > 2L * 1024 * 1024 * 1024 && comp > 0 && total / comp > 100)
            res.Add(Severity.Orta, "Arşiv", "Sıkıştırma bombası olabilir", $"Açık boyut {AnalysisResult.FormatSize(total)}, oran {total / comp}:1");
        return entries;
    }

    private static void Flag(List<ArchiveEntry> entries, AnalysisResult res)
    {
        var risky = entries.Where(e => e.Note.Contains("riskli tür")).ToList();
        if (risky.Count > 0)
        {
            var exec = risky.Where(e => FileType.ExecutableExts.Concat(FileType.ScriptExts).Concat(new[] { "lnk" }).Contains(FileType.Ext(e.Name))).ToList();
            res.Add(exec.Count > 0 ? (entries.Count <= 3 ? Severity.Yuksek : Severity.Orta) : Severity.Dusuk, "Arşiv",
                $"Arşivde {risky.Count} riskli dosya türü", string.Join(", ", risky.Take(10).Select(e => e.Name)) +
                (exec.Count > 0 && entries.Count <= 3 ? " — tek bir çalıştırılabilir içeren arşiv, e-posta zararlılarının tipik paketidir." : ""));
        }
        foreach (var e in entries.Where(e => e.Note.Contains("çift uzantı")).Take(5))
            res.Add(Severity.Yuksek, "Arşiv", "Arşivde çift uzantılı dosya: " + e.Name);
        if (entries.Any(e => e.Note.Contains("yol geçişi")))
            res.Add(Severity.Yuksek, "Arşiv", "Yol geçişi (path traversal) içeren girdi adı",
                string.Join(", ", entries.Where(e => e.Note.Contains("yol geçişi")).Take(5).Select(e => e.Name)) + " — açılırken hedef klasör dışına yazabilir.");
        var enc = entries.Count(e => e.Encrypted);
        if (enc > 0)
            res.Add(Severity.Orta, "Arşiv", $"{enc} şifreli girdi", "Parola korumalı arşivler antivirüs taramasından kaçmak için kullanılır; içerik incelenemez.");
        var nested = entries.Where(e => e.Note.Contains("iç içe arşiv")).ToList();
        if (nested.Count > 0) res.Add(Severity.Dusuk, "Arşiv", $"{nested.Count} iç içe arşiv", "İç arşivler ayrıca incelenmedi: " + string.Join(", ", nested.Take(5).Select(e => e.Name)));
        foreach (var e in entries.Where(e => e.Note.Contains("içerik PE")).Take(5))
            res.Add(Severity.Yuksek, "Arşiv", "Uzantısı gizlenmiş çalıştırılabilir: " + e.Name);
    }

    public static bool IsTraversal(string name)
    {
        var n = name.Replace('\\', '/');
        return n.StartsWith("/") || n.Split('/').Any(p => p == "..") || (n.Length > 1 && n[1] == ':');
    }

    private static bool PeekMz(ZipArchiveEntry e)
    {
        try
        {
            using var s = e.Open();
            Span<byte> b = stackalloc byte[2];
            return s.ReadAtLeast(b, 2, false) == 2 && b[0] == 'M' && b[1] == 'Z';
        }
        catch (Exception ex) when (ex is InvalidDataException or NotSupportedException or IOException)
        {
            return false;
        }
    }

    /// <summary>ISO 9660 birincil birim tanımlayıcısından dizin ağacını okur (Joliet/UDF desteklenmez; 8.3 adlar görünebilir).</summary>
    public static List<ArchiveEntry> AnalyzeIso(byte[] d, AnalysisResult res)
    {
        var entries = new List<ArchiveEntry>();
        var rep = new StructReport("Disk imajı");
        res.Reports.Add(rep);
        rep.Prop("Biçim", "ISO 9660");
        const int pvd = 0x8000;
        var label = Encoding.ASCII.GetString(d, pvd + 40, 32).Trim();
        rep.Prop("Birim etiketi", label);
        var visited = new HashSet<uint>();
        void Dir(uint lba, uint size, string path, int depth)
        {
            if (depth > 8 || !visited.Add(lba) || entries.Count >= MaxEntries) return;
            long off = (long)lba * 2048;
            long end = off + size;
            while (off < end && off < d.Length && entries.Count < MaxEntries)
            {
                var len = d[off];
                if (len == 0)
                {
                    off = (off / 2048 + 1) * 2048; // sonraki sektör
                    continue;
                }
                if (off + len > d.Length || len < 34) break;
                var ext = BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan((int)off + 2));
                var sz = BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan((int)off + 10));
                var flags = d[off + 25];
                var nl = d[off + 32];
                var nameBytes = d.AsSpan((int)off + 33, Math.Min(nl, len - 33));
                off += len;
                if (nl == 1 && (nameBytes[0] == 0 || nameBytes[0] == 1)) continue;
                var name = Encoding.ASCII.GetString(nameBytes);
                var semi = name.IndexOf(';');
                if (semi >= 0) name = name[..semi];
                name = name.TrimEnd('.');
                var full = path.Length == 0 ? name : path + "/" + name;
                if ((flags & 2) != 0) Dir(ext, sz, full, depth + 1);
                else
                {
                    var notes = new List<string>();
                    var e = FileType.Ext(name);
                    if (FileType.RiskyExts.Contains(e)) notes.Add("riskli tür");
                    if (NestedExts.Contains(e)) notes.Add("iç içe arşiv");
                    foreach (var f in FileType.NameChecks(name)) notes.Add(f.Title.ToLowerInvariant());
                    if ((flags & 1) != 0) notes.Add("gizli");
                    entries.Add(new ArchiveEntry(full, sz, sz, false, string.Join(", ", notes)));
                }
            }
        }
        var rootLba = BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(pvd + 156 + 2));
        var rootSize = BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(pvd + 156 + 10));
        Dir(rootLba, rootSize, "", 0);
        rep.Prop("Dosya sayısı", entries.Count);
        var t = new StructTable("Dosyalar", "Ad", "Boyut", "Not");
        foreach (var e in entries) t.Add(e.Name, e.Size.ToString("N0"), e.Note);
        rep.Tables.Add(t);
        res.Add(Severity.Orta, "Disk imajı", "ISO disk imajı",
            "Disk imajları bağlandığında içindeki dosyalar 'internetten indirildi' (Mark-of-the-Web) işaretini taşımaz; korumaları atlatmak için kullanılır.");
        Flag(entries, res);
        if (entries.Any(e => e.Note.Contains("gizli")))
            res.Add(Severity.Orta, "Disk imajı", "Gizli dosyalar", string.Join(", ", entries.Where(e => e.Note.Contains("gizli")).Take(8).Select(e => e.Name)));
        return entries;
    }
}
