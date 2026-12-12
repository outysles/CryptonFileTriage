using System.Security;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Crypton.FileTriage.App.Services;

/// <summary>Tema ile uyumlu, kodla oluşturulan basit diyaloglar.</summary>
public static class Dialogs
{
    private static Window NewWindow(string title, double width = 460)
    {
        var w = new Window
        {
            Title = title,
            Width = width,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ShowInTaskbar = false,
            Style = (Style)Application.Current.FindResource("CryptonWindow"),
        };
        var owner = Application.Current.MainWindow;
        if (owner != null && owner.IsVisible && owner != w) w.Owner = owner;
        else w.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        return w;
    }

    private static TextBlock Text(string s, string? style = null)
    {
        var t = new TextBlock { Text = s, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) };
        if (style != null) t.Style = (Style)Application.Current.FindResource(style);
        return t;
    }

    private static TextBlock FieldError() => new()
    {
        Style = (Style)Application.Current.FindResource("FieldError"),
        Visibility = Visibility.Collapsed,
    };

    private static StackPanel Buttons(params Button[] buttons)
    {
        var p = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 14, 0, 0) };
        foreach (var b in buttons) p.Children.Add(b);
        return p;
    }

    private static Button Btn(string text, bool accent = false, bool danger = false)
    {
        var b = new Button { Content = text, MinWidth = 90 };
        if (accent) b.Style = (Style)Application.Current.FindResource("AccentButton");
        if (danger) b.Style = (Style)Application.Current.FindResource("DangerButton");
        return b;
    }

    public static string? Input(string title, string prompt, string initial = "")
    {
        var w = NewWindow(title);
        var box = new TextBox { Text = initial, MaxLength = 256 };
        var ok = Btn("Tamam", accent: true);
        ok.IsDefault = true;
        var cancel = Btn("İptal");
        cancel.IsCancel = true;
        string? result = null;
        var err = FieldError();
        ok.Click += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(box.Text))
            {
                err.Text = "Bu alan zorunludur.";
                err.Visibility = Visibility.Visible;
                Shake.Flag(box);
                return;
            }
            result = box.Text;
            w.DialogResult = true;
        };
        box.TextChanged += (_, _) => { err.Visibility = Visibility.Collapsed; Shake.Clear(box); };
        var root = new StackPanel { Margin = new Thickness(20) };
        root.Children.Add(Text(prompt));
        root.Children.Add(box);
        root.Children.Add(err);
        root.Children.Add(Buttons(ok, cancel));
        w.Content = root;
        w.Loaded += (_, _) => { box.Focus(); box.SelectAll(); };
        return w.ShowDialog() == true ? result : null;
    }

    /// <summary>Onay. <paramref name="requireCheck"/> verilirse onay kutusu işaretlenmeden düğme etkinleşmez.</summary>
    public static bool Confirm(string title, string message, string confirmText = "Evet", bool danger = false, string? requireCheck = null)
    {
        var w = NewWindow(title);
        var ok = Btn(confirmText, accent: !danger, danger: danger);
        var cancel = Btn("Vazgeç");
        cancel.IsCancel = true;
        cancel.IsDefault = true;
        ok.Click += (_, _) => w.DialogResult = true;
        var root = new StackPanel { Margin = new Thickness(20) };
        root.Children.Add(Text(message));
        if (requireCheck != null)
        {
            var cb = new CheckBox { Content = new TextBlock { Text = requireCheck, TextWrapping = TextWrapping.Wrap } };
            ok.IsEnabled = false;
            cb.Checked += (_, _) => ok.IsEnabled = true;
            cb.Unchecked += (_, _) => ok.IsEnabled = false;
            root.Children.Add(cb);
        }
        root.Children.Add(Buttons(ok, cancel));
        w.Content = root;
        return w.ShowDialog() == true;
    }

    public static void Info(string title, string message, bool error = false)
    {
        var w = NewWindow(title);
        var ok = Btn("Tamam", accent: true);
        ok.IsDefault = true;
        ok.IsCancel = true;
        ok.Click += (_, _) => w.DialogResult = true;
        var root = new StackPanel { Margin = new Thickness(20) };
        var t = Text(message);
        if (error) t.Foreground = (Brush)Application.Current.FindResource("Danger");
        root.Children.Add(t);
        root.Children.Add(Buttons(ok));
        w.Content = root;
        w.ShowDialog();
    }

    /// <summary>Parola ister. Dönen SecureString'i çağıran Dispose etmelidir.</summary>
    public static SecureString? AskPassword(string title, string prompt)
    {
        var w = NewWindow(title);
        var pb = new PasswordBox();
        var ok = Btn("Tamam", accent: true);
        ok.IsDefault = true;
        var cancel = Btn("İptal");
        cancel.IsCancel = true;
        SecureString? result = null;
        var err = FieldError();
        ok.Click += (_, _) =>
        {
            if (pb.SecurePassword.Length == 0)
            {
                err.Text = "Parola zorunludur.";
                err.Visibility = Visibility.Visible;
                Shake.Flag(pb);
                return;
            }
            result = pb.SecurePassword.Copy();
            w.DialogResult = true;
        };
        pb.PasswordChanged += (_, _) => { err.Visibility = Visibility.Collapsed; Shake.Clear(pb); };
        var root = new StackPanel { Margin = new Thickness(20) };
        root.Children.Add(Text(prompt));
        root.Children.Add(pb);
        root.Children.Add(err);
        root.Children.Add(Buttons(ok, cancel));
        w.Content = root;
        w.Loaded += (_, _) => pb.Focus();
        var shown = w.ShowDialog() == true;
        pb.Clear();
        return shown ? result : null;
    }
}
