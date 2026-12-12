# Derler, test eder, kodu GitHub'a gönderir ve dist'i yeni bir sürüm (Release) olarak yükler.
# Kullanım: .\release.ps1 "Yapılan değişikliklerin kısa açıklaması"
param([string]$Notes = "Güncelleme")
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
foreach ($p in "$env:LOCALAPPDATA\Programs\MinGit\cmd", "$env:LOCALAPPDATA\Programs\gh\bin") { if (Test-Path $p) { $env:PATH = "$p;$env:PATH" } }

& "$PSScriptRoot\build.ps1"
if ($LASTEXITCODE) { throw "Derleme veya testler başarısız; sürüm yayımlanmadı." }

$last = gh release list --limit 1 --json tagName --jq '.[0].tagName'
$v = if ($last -match '^v(\d+)\.(\d+)\.(\d+)$') { "v$($Matches[1]).$($Matches[2]).$([int]$Matches[3] + 1)" } else { 'v1.0.0' }

git add -A
git diff --cached --quiet
if ($LASTEXITCODE) { git commit --trailer "Co-authored-by: Grok Build <cursoragent@cursor.com>" -q -m "$v - $Notes" }
git push -q
gh release create $v dist/CryptonFileTriage.exe dist/KULLANIM.md dist/SHA256SUMS.txt --title $v --notes $Notes
if ($LASTEXITCODE) { throw "Sürüm oluşturulamadı." }
Write-Host "Yayımlandı: $v"