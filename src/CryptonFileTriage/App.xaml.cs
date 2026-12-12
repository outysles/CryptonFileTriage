using System.Windows;
using Crypton.FileTriage.App.Mvvm;
using Crypton.FileTriage.App.Services;
using Crypton.FileTriage.App.ViewModels;

namespace Crypton.FileTriage.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // Hata ayrıntıları diske veya ağa yazılmaz; kullanıcıya yalnızca Türkçe özet gösterilir.
        DispatcherUnhandledException += (_, args) =>
        {
            args.Handled = true;
            Dialogs.Info("Hata", ErrorText.ToUserMessage(args.Exception), error: true);
        };
        AsyncCommand.ErrorHandler = ex => Dialogs.Info("Hata", ErrorText.ToUserMessage(ex), error: true);

        var vm = new MainViewModel(new SettingsStore());
        var window = new MainWindow { DataContext = vm };
        MainWindow = window;
        window.Show();
        // Komut satırından verilen dosya yalnızca incelenir; asla açılmaz/çalıştırılmaz.
        var files = e.Args.Where(File.Exists).ToArray();
        if (files.Length > 0) _ = vm.AnalyzePathsAsync(files);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        base.OnExit(e);
        // Arka planda süreç kalmasın (bekleyen ağ isteği, iş parçacığı vb.).
        Environment.Exit(e.ApplicationExitCode);
    }
}

public static class ErrorText
{
    public static string ToUserMessage(Exception ex) => ex switch
    {
        FileTooLargeException f => f.Message,
        UnauthorizedAccessException => "Dosyaya erişim izni yok.",
        FileNotFoundException => "Dosya bulunamadı (antivirüs tarafından kaldırılmış olabilir).",
        IOException io => "Dosya okunamadı veya yazılamadı: " + io.Message,
        OperationCanceledException => "İşlem iptal edildi.",
        _ => "Beklenmeyen bir hata oluştu (" + ex.GetType().Name + ").",
    };
}
