using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace Crypton.FileTriage.App.Services;

/// <summary>
/// Zorunlu alan uyarısı: alanı kısa süre yatay titretir ve odaklar.
/// Görünüm modeli Trigger değerini artırarak tetikler; HasError kenarlığı kırmızı yapar.
/// Windows'ta animasyonlar kapalıysa titreme yapılmaz (mesaj ve kırmızı kenarlık yine gösterilir).
/// </summary>
public static class Shake
{
    public static readonly DependencyProperty TriggerProperty = DependencyProperty.RegisterAttached(
        "Trigger", typeof(int), typeof(Shake), new PropertyMetadata(0, (d, e) =>
        {
            if ((int)e.NewValue > 0 && d is FrameworkElement fe) Run(fe);
        }));

    public static readonly DependencyProperty HasErrorProperty = DependencyProperty.RegisterAttached(
        "HasError", typeof(bool), typeof(Shake), new PropertyMetadata(false));

    public static int GetTrigger(DependencyObject d) => (int)d.GetValue(TriggerProperty);
    public static void SetTrigger(DependencyObject d, int v) => d.SetValue(TriggerProperty, v);
    public static bool GetHasError(DependencyObject d) => (bool)d.GetValue(HasErrorProperty);
    public static void SetHasError(DependencyObject d, bool v) => d.SetValue(HasErrorProperty, v);

    public static void Run(FrameworkElement fe)
    {
        fe.Focus();
        if (!SystemParameters.ClientAreaAnimation) return;
        if (fe.RenderTransform is not TranslateTransform t)
        {
            t = new TranslateTransform();
            fe.RenderTransform = t;
        }
        var a = new DoubleAnimationUsingKeyFrames { Duration = TimeSpan.FromMilliseconds(360) };
        double[] offsets = { -8, 8, -6, 6, -3, 3, 0 };
        for (var i = 0; i < offsets.Length; i++)
            a.KeyFrames.Add(new LinearDoubleKeyFrame(offsets[i], KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(50 * (i + 1)))));
        t.BeginAnimation(TranslateTransform.XProperty, a);
    }

    /// <summary>Kod arkası için: hata durumunu ayarlar ve titretir.</summary>
    public static void Flag(FrameworkElement fe)
    {
        SetHasError(fe, true);
        Run(fe);
    }

    public static void Clear(params FrameworkElement[] elements)
    {
        foreach (var e in elements) SetHasError(e, false);
    }
}
