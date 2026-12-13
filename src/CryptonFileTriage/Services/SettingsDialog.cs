using System.Windows;
using System.Windows.Controls;

namespace Crypton.FileTriage.App.Services;

/// <summary>Uygulama ayarları (Explorer sağ tık menüsü kaydı).</summary>
public static class SettingsDialog
{
    public static bool Show()
    {
        var w = new Window
        {
            Title = "Ayarlar",
            Width = 520,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ShowInTaskbar = false,
            Owner = Application.Current.MainWindow,
            Style = (Style)Application.Current.FindResource("CryptonWindow"),
        };
        var root = new StackPanel { Margin = new Thickness(20) };
        var menu = new CheckBox { Content = "Sağ tık menüsüne 'File Triage ile incele' ekle", IsChecked = ShellMenu.IsRegistered };
        root.Children.Add(menu);

        var ok = new Button { Content = "Kaydet", MinWidth = 90, IsDefault = true, Style = (Style)Application.Current.FindResource("AccentButton") };
        var cancel = new Button { Content = "Vazgeç", MinWidth = 90, IsCancel = true, Margin = new Thickness(8, 0, 0, 0) };
        ok.Click += (_, _) => w.DialogResult = true;
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 16, 0, 0) };
        buttons.Children.Add(ok);
        buttons.Children.Add(cancel);
        root.Children.Add(buttons);
        w.Content = root;
        if (w.ShowDialog() != true) return false;

        if (menu.IsChecked == true) ShellMenu.Register(); else ShellMenu.Unregister();
        return true;
    }
}
