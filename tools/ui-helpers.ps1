# Geliştirme sırasında arayüzü UI Automation ile sürmek ve ekran görüntüsü almak için yardımcılar.
# Gerçek kullanıcı verisiyle kullanmayın; CRYPTON_FT_DATA_DIR ile ayrı bir test klasörü kullanın.
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
Add-Type @"
using System; using System.Runtime.InteropServices;
public static class W {
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int hh, bool repaint);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
}
"@
$AE = [System.Windows.Automation.AutomationElement]
$TS = [System.Windows.Automation.TreeScope]

function Get-AppWindow([int]$procId, [string]$title = $null) {
    for ($i = 0; $i -lt 50; $i++) {
        $c = New-Object System.Windows.Automation.PropertyCondition($AE::ProcessIdProperty, $procId)
        $wins = $AE::RootElement.FindAll($TS::Children, $c)
        foreach ($w in $wins) { if (-not $title -or $w.Current.Name -like "*$title*") { return $w } }
        # Sahibi olan diyaloglar UIA ağacında ana pencerenin altında görünür
        $wc = New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, [System.Windows.Automation.ControlType]::Window)
        foreach ($w in $wins) {
            foreach ($child in $w.FindAll($TS::Children, $wc)) { if ($title -and $child.Current.Name -like "*$title*") { return $child } }
        }
        Start-Sleep -Milliseconds 200
    }
    throw "Pencere bulunamadı"
}

function Find-ByName($root, [string]$name, [int]$timeoutMs = 5000) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
        $c = New-Object System.Windows.Automation.PropertyCondition($AE::NameProperty, $name)
        $e = $root.FindFirst($TS::Descendants, $c)
        if ($e) { return $e }
        Start-Sleep -Milliseconds 150
    }
    throw "Öğe bulunamadı: $name"
}

function Find-AllByType($root, $controlType) {
    $c = New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $controlType)
    return $root.FindAll($TS::Descendants, $c)
}

function Invoke-El($el) {
    $p = $el.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern); $p.Invoke()
}
function Toggle-El($el) {
    $p = $el.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern); $p.Toggle()
}
function Select-El($el) {
    $p = $el.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern); $p.Select()
}
function Set-Value($el, [string]$v) {
    $p = $el.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern); $p.SetValue($v)
}

function Save-Shot($win, [string]$path) {
    $h = [IntPtr]$win.Current.NativeWindowHandle
    Start-Sleep -Milliseconds 400
    $r = New-Object W+RECT; [W]::GetWindowRect($h, [ref]$r) | Out-Null
    $bmp = New-Object System.Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    [W]::PrintWindow($h, $hdc, 2) | Out-Null   # PW_RENDERFULLCONTENT: başka pencereler örtse bile
    $g.ReleaseHdc($hdc)
    $bmp.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
}
