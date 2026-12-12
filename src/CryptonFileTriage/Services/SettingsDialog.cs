using System.Windows;
using System.Windows.Controls;

namespace Crypton.FileTriage.App.Services;

/// <summary>Çevrimiçi itibar ayarları. Anahtarlar DPAPI (CurrentUser) ile şifrelenerek saklanır; boş bırakılan alan mevcut anahtarı korur.</summary>
public static class SettingsDialog
{
    public static bool Show(SettingsStore store)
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
        TextBlock T(string s, string style = "Hint") => new() { Text = s, Style = (Style)Application.Current.FindResource(style) };

        var online = new CheckBox { Content = "Çevrimiçi karma itibar sorgusunu etkinleştir", IsChecked = store.Settings.OnlineEnabled };
        var menu = new CheckBox { Content = "Sağ tık menüsüne 'File Triage ile incele' ekle", IsChecked = ShellMenu.IsRegistered, Margin = new Thickness(0, 0, 0, 10) };
        root.Children.Add(menu);
        root.Children.Add(online);

        PasswordBox Key(string label, string name)
        {
            root.Children.Add(T(label, "Label"));
            var pb = new PasswordBox();
            root.Children.Add(pb);
            root.Children.Add(T(store.GetKey(name) != null ? "Kayıtlı bir anahtar var. Değiştirmek için yenisini girin; silmek için '-' yazın." : "Tanımlı değil."));
            return pb;
        }
        var abuse = Key("abuse.ch Auth-Key (MalwareBazaar)", SettingsStore.AbuseCh);
        var vt = Key("VirusTotal API anahtarı", SettingsStore.VirusTotal);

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
        store.Settings.OnlineEnabled = online.IsChecked == true;
        void Apply(PasswordBox pb, string name)
        {
            if (pb.Password == "-") store.SetKey(name, null);
            else if (pb.Password.Length > 0) store.SetKey(name, pb.Password);
        }
        Apply(abuse, SettingsStore.AbuseCh);
        Apply(vt, SettingsStore.VirusTotal);
        store.Save();
        return true;
    }
}
