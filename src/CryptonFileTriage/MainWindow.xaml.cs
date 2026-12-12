using System.Data;
using System.Windows;
using System.Windows.Controls;
using Crypton.FileTriage.App.ViewModels;

namespace Crypton.FileTriage.App;

public partial class MainWindow : Window
{
    public MainWindow() => InitializeComponent();

    private MainViewModel Vm => (MainViewModel)DataContext;

    // Bırakılan dosyalar yalnızca yol olarak alınır; kabuk işlemi (açma/çalıştırma) tetiklenmez.
    private void OnDragOver(object sender, DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
        DropZone.BorderBrush = (System.Windows.Media.Brush)FindResource(e.Effects == DragDropEffects.Copy ? "Accent" : "BorderStrong");
        e.Handled = true;
    }

    private void OnDragLeave(object sender, DragEventArgs e) => DropZone.BorderBrush = (System.Windows.Media.Brush)FindResource("BorderStrong");

    private async void OnDrop(object sender, DragEventArgs e)
    {
        DropZone.BorderBrush = (System.Windows.Media.Brush)FindResource("BorderStrong");
        if (e.Data.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0)
            await Vm.AnalyzePathsAsync(files);
    }

    private void OnAutoColumn(object sender, DataGridAutoGeneratingColumnEventArgs e)
    {
        if (sender is DataGrid { ItemsSource: DataView dv } && dv.Table!.Columns.Contains(e.PropertyName))
            e.Column.Header = dv.Table.Columns[e.PropertyName]!.Caption;
        e.Column.Width = new DataGridLength(1, DataGridLengthUnitType.Auto);
        e.Column.MaxWidth = 700;
    }
}
