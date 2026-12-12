using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Data;
using System.Net.Http;
using System.Text;
using System.Windows;
using System.Windows.Data;
using Crypton.FileTriage.App.Mvvm;
using Crypton.FileTriage.App.Services;
using Crypton.FileTriage.Pe;
using Crypton.FileTriage.Reputation;
using Microsoft.Win32;

namespace Crypton.FileTriage.App.ViewModels;

public sealed class TableVm(StructTable t)
{
    public string Title { get; } = $"{t.Title} ({t.Rows.Count})";
    public DataView View { get; } = ToView(t);

    private static DataView ToView(StructTable t)
    {
        var dt = new DataTable();
        for (var i = 0; i < t.Columns.Length; i++) dt.Columns.Add(new DataColumn("c" + i, typeof(string)) { Caption = t.Columns[i] });
        foreach (var r in t.Rows) dt.Rows.Add(r.Take(t.Columns.Length).Cast<object>().ToArray());
        return dt.DefaultView;
    }
}

public sealed class ReportVm(StructReport r, bool showKind)
{
    public string Kind { get; } = r.Kind;
    public bool ShowKind { get; } = showKind;
    public List<KeyValuePair<string, string>> Properties { get; } = r.Properties;
    public List<TableVm> Tables { get; } = r.Tables.Where(t => t.Rows.Count > 0).Select(t => new TableVm(t)).ToList();
    public string? TextPreview { get; } = r.TextPreview;
    public string? TextPreviewTitle { get; } = r.TextPreviewTitle;
}

public sealed class ResultVm(AnalysisResult r)
{
    public AnalysisResult R { get; } = r;
    public string Name => R.FileName;
    public string VerdictName => R.VerdictName;
    public Verdict Verdict => R.Verdict;
    public List<Finding> Findings { get; } = r.Findings.OrderByDescending(f => f.Severity).ThenBy(f => f.Category).ToList();
    public List<ReportVm> Reports { get; } = r.Reports.Select(x => new ReportVm(x, r.Reports.Count > 1)).ToList();
    public string StructureTitle => R.Reports.Count == 0 ? "Yapı" : string.Join(" · ", R.Reports.Select(x => x.Kind).Distinct());
    public bool HasStructure => R.Reports.Count > 0;
    public string EntropyText => $"{R.Entropy:0.000} bit/bayt" + (R.Entropy >= Entropy.High ? " — yüksek (sıkıştırılmış/şifreli veri)" : "");
    public string TypeMatch => FileType.Expected(R.ClaimedExtension) is { Length: > 0 } ex
        ? ex.Contains(R.Kind) ? "Uzantı ile uyumlu" : "UYUMSUZ — uzantı farklı bir tür bildiriyor"
        : "Uzantı için beklenen tür tanımlı değil";
    public string SignatureText => R.Signature == null ? "—" : R.Signature.StateName + (R.Signature.Signer != null ? " — " + R.Signature.Signer : "");
    public string CountsText => $"{R.Findings.Count(f => f.Severity == Severity.Yuksek)} yüksek · {R.Findings.Count(f => f.Severity == Severity.Orta)} orta · {R.Findings.Count(f => f.Severity == Severity.Dusuk)} düşük";
    public ObservableCollection<ReputationResult> Reputation { get; } = new();
}

public sealed class MainViewModel : ObservableObject
{
    private readonly SettingsStore _settings;
    private readonly FileAnalyzer _analyzer = new(new WinTrustVerifier());
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(20) };
    private ResultVm? _selected;
    private string _status = "Bir dosyayı sürükleyip bırakın veya 'Aç' ile seçin. Dosya yalnızca bayt olarak okunur; asla çalıştırılmaz.";
    private bool _busy;
    private string _stringFilter = "";
    private bool _onlyFlagged;
    private ICollectionView? _strings;
    private CancellationTokenSource? _repCts;

    public MainViewModel(SettingsStore settings)
    {
        _settings = settings;
        OpenCommand = new AsyncCommand(OpenAsync, () => !Busy);
        SaveCopyCommand = new RelayCommand(SaveCopy, () => Selected?.R.FilePath != null);
        ExportMarkdownCommand = new RelayCommand(() => SaveText("Rapor (Markdown)", "md", Export.Markdown(Selected!.R, Selected.Reputation.Select(x => $"{x.Provider}: {x.StatusText} — {x.Message}"))), () => Selected != null);
        ExportFindingsCsvCommand = new RelayCommand(() => SaveText("Bulgular (CSV)", "csv", Export.FindingsCsv(Selected!.R), bom: true), () => Selected != null);
        ExportIocCsvCommand = new RelayCommand(p => SaveText("IOC (CSV)", "csv", Export.IocCsv(Selected!.R, p as string != "raw"), bom: true), _ => Selected != null);
        CopyIocCommand = new RelayCommand(p => CopyText(Export.IocText(Selected!.R, p as string != "raw")), _ => Selected != null);
        CopyCommand = new RelayCommand(p => CopyText(p as string ?? ""), p => p is string s && s.Length > 0);
        ReputationCommand = new AsyncCommand(LookupAsync, () => Selected != null && OnlineEnabled && HasKeys && !Busy);
        SettingsCommand = new RelayCommand(OpenSettings);
        ClearCommand = new RelayCommand(() => { Recent.Clear(); Selected = null; }, () => Recent.Count > 0);
    }

    public ObservableCollection<ResultVm> Recent { get; } = new();
    public AsyncCommand OpenCommand { get; }
    public RelayCommand SaveCopyCommand { get; }
    public RelayCommand ExportMarkdownCommand { get; }
    public RelayCommand ExportFindingsCsvCommand { get; }
    public RelayCommand ExportIocCsvCommand { get; }
    public RelayCommand CopyIocCommand { get; }
    public RelayCommand CopyCommand { get; }
    public AsyncCommand ReputationCommand { get; }
    public RelayCommand SettingsCommand { get; }
    public RelayCommand ClearCommand { get; }

    public bool OnlineEnabled => _settings.Settings.OnlineEnabled;
    public bool HasKeys => _settings.GetKey(SettingsStore.AbuseCh) != null || _settings.GetKey(SettingsStore.VirusTotal) != null;
    public string OnlineHint => !OnlineEnabled ? "Çevrimiçi itibar sorgusu kapalı. Ayarlar'dan açabilirsiniz."
        : !HasKeys ? "Çevrimiçi sorgu açık ancak API anahtarı tanımlı değil (Ayarlar)."
        : "Yalnızca SHA-256 karması gönderilir; dosyanın kendisi asla yüklenmez.";

    public ResultVm? Selected
    {
        get => _selected;
        set
        {
            if (!Set(ref _selected, value)) return;
            _strings = value == null ? null : CollectionViewSource.GetDefaultView(value.R.Strings);
            if (_strings != null) _strings.Filter = FilterString;
            Raise(nameof(Strings));
            Raise(nameof(HasSelection));
            Raise(nameof(StringsInfo));
        }
    }

    public bool HasSelection => _selected != null;
    public ICollectionView? Strings => _strings;
    public string StringsInfo => _selected == null ? "" : $"{_selected.R.Strings.Count:N0} dize ({_selected.R.Strings.Count(s => s.Highlight):N0} işaretli)" +
        (_selected.R.Strings.Count >= StringExtractor.MaxStrings ? $" — ilk {StringExtractor.MaxStrings:N0} dize" : "");

    public string StringFilter
    {
        get => _stringFilter;
        set { if (Set(ref _stringFilter, value)) _strings?.Refresh(); }
    }

    public bool OnlyFlagged
    {
        get => _onlyFlagged;
        set { if (Set(ref _onlyFlagged, value)) _strings?.Refresh(); }
    }

    private bool FilterString(object o)
    {
        var s = (ExtractedString)o;
        if (_onlyFlagged && !s.Highlight) return false;
        return _stringFilter.Length == 0 || s.Text.Contains(_stringFilter, StringComparison.OrdinalIgnoreCase) || s.KindName.Contains(_stringFilter, StringComparison.OrdinalIgnoreCase);
    }

    public string Status { get => _status; set => Set(ref _status, value); }
    public bool Busy { get => _busy; private set => Set(ref _busy, value); }

    private async Task OpenAsync()
    {
        // Yalnızca seçim yapılır; dosya kabuk tarafından açılmaz (DereferenceLinks=false: .lnk hedefine gidilmez).
        var dlg = new OpenFileDialog
        {
            Title = "İncelenecek dosyayı seçin (dosya açılmaz, yalnızca okunur)",
            Filter = "Tüm dosyalar (*.*)|*.*",
            Multiselect = true,
            DereferenceLinks = false,
            CheckFileExists = true,
        };
        if (dlg.ShowDialog() == true) await AnalyzePathsAsync(dlg.FileNames);
    }

    public async Task AnalyzePathsAsync(IEnumerable<string> paths)
    {
        if (Busy) return;
        Busy = true;
        try
        {
            foreach (var p in paths)
            {
                if (Directory.Exists(p)) { Status = "Klasörler incelenmez: " + p; continue; }
                Status = "İnceleniyor: " + Path.GetFileName(p);
                try
                {
                    var r = await Task.Run(() => _analyzer.AnalyzeFile(p));
                    var vm = new ResultVm(r);
                    Recent.Insert(0, vm);
                    Selected = vm;
                    Status = $"{r.FileName}: {r.VerdictName} — öneri: {r.Recommendation}. (Statik inceleme; dosya çalıştırılmadı.)";
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FileTooLargeException)
                {
                    Status = Path.GetFileName(p) + ": " + ErrorText.ToUserMessage(ex);
                    Dialogs.Info("İncelenemedi", Status, error: true);
                }
            }
        }
        finally { Busy = false; }
    }

    private void SaveCopy()
    {
        var r = Selected!.R;
        if (!Dialogs.Confirm("Kopyasını kaydet",
                $"'{r.FileName}' dosyasının birebir kopyası kaydedilecek.\n\nKarar: {r.VerdictName} — öneri: {r.Recommendation}.\n\n" +
                "Kopya, özgün dosya gibi tehlikeli olabilir. Kaydettikten sonra çift tıklamayın; Crypton File Triage dosyayı açmaz veya çalıştırmaz.",
                "Kaydet", danger: r.Verdict >= Verdict.Orta, requireCheck: "Riskleri anladım; dosyayı açmayacağım."))
            return;
        var dlg = new SaveFileDialog { Title = "Kopyayı kaydet", FileName = r.FileName, Filter = "Tüm dosyalar (*.*)|*.*", AddExtension = false };
        if (dlg.ShowDialog() != true) return;
        if (string.Equals(Path.GetFullPath(dlg.FileName), Path.GetFullPath(r.FilePath!), StringComparison.OrdinalIgnoreCase)) return;
        File.Copy(r.FilePath!, dlg.FileName, overwrite: true);
        Status = "Kopya kaydedildi (açılmadı): " + dlg.FileName;
    }

    private void SaveText(string title, string ext, string content, bool bom = false)
    {
        var dlg = new SaveFileDialog
        {
            Title = title,
            FileName = Path.GetFileNameWithoutExtension(Selected!.R.FileName) + "-triage." + ext,
            Filter = ext == "md" ? "Markdown (*.md)|*.md" : "CSV (*.csv)|*.csv",
        };
        if (dlg.ShowDialog() != true) return;
        File.WriteAllText(dlg.FileName, content, new UTF8Encoding(bom));
        Status = "Kaydedildi: " + dlg.FileName;
    }

    private void CopyText(string s)
    {
        try
        {
            Clipboard.SetText(s);
            Status = "Panoya kopyalandı.";
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            Status = "Pano şu anda kullanılamıyor.";
        }
    }

    private async Task LookupAsync()
    {
        var sel = Selected!;
        if (!Dialogs.Confirm("Çevrimiçi sorgu", $"'{sel.Name}' dosyasının yalnızca SHA-256 karması tanımlı sağlayıcılara (MalwareBazaar / VirusTotal) gönderilecek.\nDosyanın kendisi gönderilmez.\n\n{sel.R.Sha256}", "Sorgula"))
            return;
        _repCts?.Cancel();
        _repCts = new CancellationTokenSource();
        Busy = true;
        try
        {
            Status = "Karma sorgulanıyor…";
            var svc = ReputationService.Create(_http, _settings.GetKey(SettingsStore.AbuseCh), _settings.GetKey(SettingsStore.VirusTotal));
            var res = await svc.LookupAsync(sel.R.Sha256, _repCts.Token);
            sel.Reputation.Clear();
            foreach (var r in res) sel.Reputation.Add(r);
            Status = "İtibar sorgusu tamamlandı: " + string.Join(", ", res.Select(r => $"{r.Provider}={r.StatusText}"));
        }
        finally { Busy = false; }
    }

    private void OpenSettings()
    {
        if (!SettingsDialog.Show(_settings)) return;
        Raise(nameof(OnlineEnabled));
        Raise(nameof(HasKeys));
        Raise(nameof(OnlineHint));
        Status = "Ayarlar kaydedildi.";
    }
}
