# logo-drawing.xaml çiziminden çok boyutlu Windows ikonu (app.ico) üretir; uygulama içi logo ile birebir aynıdır.
# Kullanım: powershell -ExecutionPolicy Bypass -File assets\make-icon.ps1
Add-Type -AssemblyName PresentationCore, PresentationFramework, WindowsBase
$ErrorActionPreference = 'Stop'
$out = Join-Path $PSScriptRoot 'app.ico'
$xaml = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'logo-drawing.xaml'))
$sizes = 16, 24, 32, 48, 64, 128, 256

$frames = foreach ($sz in $sizes) {
    $drawing = [Windows.Markup.XamlReader]::Parse($xaml)
    $visual = New-Object Windows.Media.DrawingVisual
    $dc = $visual.RenderOpen()
    $dc.PushTransform((New-Object Windows.Media.ScaleTransform ($sz / 256.0), ($sz / 256.0)))
    $dc.DrawDrawing($drawing)
    $dc.Close()
    $rtb = New-Object Windows.Media.Imaging.RenderTargetBitmap $sz, $sz, 96, 96, ([Windows.Media.PixelFormats]::Pbgra32)
    $rtb.Render($visual)
    $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder
    $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($rtb))
    $ms = New-Object IO.MemoryStream
    $enc.Save($ms)
    , $ms.ToArray()
}

$fs = [IO.File]::Create($out)
$bw = New-Object IO.BinaryWriter $fs
$bw.Write([UInt16]0); $bw.Write([UInt16]1); $bw.Write([UInt16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]; $data = $frames[$i]
    $dim = if ($sz -ge 256) { 0 } else { $sz }
    $bw.Write([byte]$dim); $bw.Write([byte]$dim); $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([UInt16]1); $bw.Write([UInt16]32)
    $bw.Write([UInt32]$data.Length); $bw.Write([UInt32]$offset)
    $offset += $data.Length
}
foreach ($data in $frames) { $bw.Write([byte[]]$data) }
$bw.Close()
Write-Host "Oluşturuldu: $out"
