# Packs ob2-template into an .opk with the entry order OB2 expects.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File .\build-opk.ps1

param(
    [string]$SourceDir = $PSScriptRoot,
    [string]$OutFile = (Join-Path (Split-Path $PSScriptRoot -Parent) "AWS-WAF-Login-Template.opk")
)

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$entries = @("readme.md", "metadata.json", "settings.json", "script.loli", "startup.loli")
foreach ($e in $entries) {
    if (-not (Test-Path (Join-Path $SourceDir $e))) { throw "missing $e in $SourceDir" }
}

Get-Content (Join-Path $SourceDir "metadata.json") -Raw | ConvertFrom-Json | Out-Null
Get-Content (Join-Path $SourceDir "settings.json") -Raw | ConvertFrom-Json | Out-Null

if (Test-Path $OutFile) { Remove-Item $OutFile -Force }

$utf8 = New-Object System.Text.UTF8Encoding($false)
$zipStream = [System.IO.File]::Open($OutFile, [System.IO.FileMode]::CreateNew)
$zip = New-Object System.IO.Compression.ZipArchive($zipStream, [System.IO.Compression.ZipArchiveMode]::Create)

foreach ($name in $entries) {
    $text = [System.IO.File]::ReadAllText((Join-Path $SourceDir $name), $utf8)
    $entry = $zip.CreateEntry($name, [System.IO.Compression.CompressionLevel]::Optimal)
    $stream = $entry.Open()
    $bytes = $utf8.GetBytes($text)
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Dispose()
    "{0,-16} {1,7} bytes" -f $name, $bytes.Length
}

$zip.Dispose()
$zipStream.Dispose()

$size = (Get-Item $OutFile).Length
"packed  $OutFile"
"size    $size bytes"
"sha256  " + (Get-FileHash $OutFile -Algorithm SHA256).Hash
