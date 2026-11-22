# Prüft, dass ein anderes Programm (z. B. Bitwarden) den Text aus Set-SecretClipboard lesen kann,
# während das Skript auf Enter wartet. Read-Host verarbeitet keine Fensternachrichten – ohne Flush
# bekam Bitwarden dann nichts. Nutzt einen Platzhaltertext, keinen Schlüssel; leert danach die Zwischenablage.
$ErrorActionPreference = "Stop"
$client = (Resolve-Path (Join-Path $PSScriptRoot "..\client\ssh-zugang-einrichten.ps1")).Path
$work = Join-Path ([IO.Path]::GetTempPath()) ("clipboard-test-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
$text = "ssh-hardening-test-" + [guid]::NewGuid()

function Assert([bool] $condition, [string] $message) { if (-not $condition) { throw "FEHLER: $message" } }

# Setzt den Text wie das Client-Skript und wartet dann, ohne Nachrichten zu verarbeiten – wie Read-Host.
$setter = @'
param([string] $Client, [string] $Text, [string] $Out)
$ErrorActionPreference = "Stop"
$OnWindows = $true
$tokens = $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Client, [ref]$tokens, [ref]$errors)
$fn = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq "Set-SecretClipboard" }, $true) | Select-Object -First 1
. ([scriptblock]::Create($fn.Extent.Text))
$mode = Set-SecretClipboard $Text
[IO.File]::WriteAllText($Out, $mode)
Add-Type -Name Native -Namespace ClipboardTest -MemberDefinition '[DllImport("kernel32.dll")] public static extern void Sleep(uint ms);'
[ClipboardTest.Native]::Sleep(20000)
'@

# Liest die Zwischenablage wie Bitwarden/Electron: OpenClipboard + GetClipboardData(CF_UNICODETEXT).
$reader = @'
param([string] $Out)
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public static class ClipboardRead {
  [DllImport("user32.dll")] static extern bool OpenClipboard(IntPtr h);
  [DllImport("user32.dll")] static extern bool CloseClipboard();
  [DllImport("user32.dll")] static extern IntPtr GetClipboardData(uint f);
  [DllImport("kernel32.dll")] static extern IntPtr GlobalLock(IntPtr h);
  [DllImport("kernel32.dll")] static extern bool GlobalUnlock(IntPtr h);
  public static string Text() {
    if (!OpenClipboard(IntPtr.Zero)) return "";
    try {
      IntPtr h = GetClipboardData(13);
      if (h == IntPtr.Zero) return "";
      IntPtr p = GlobalLock(h);
      try { return Marshal.PtrToStringUni(p); } finally { GlobalUnlock(h); }
    } finally { CloseClipboard(); }
  }
}
"@
[IO.File]::WriteAllText($Out, [ClipboardRead]::Text())
'@

$setterProcess = $null
try {
    $clipboardWorks = $true
    try { Set-Clipboard -Value "probe"; $clipboardWorks = (Get-Clipboard -Raw) -eq "probe" } catch { $clipboardWorks = $false }
    if (-not $clipboardWorks) {
        Write-Host "Zwischenablage auf diesem Rechner nicht nutzbar – Test übersprungen"
        exit 0
    }

    Set-Content -Path "$work\setter.ps1" -Value $setter -Encoding UTF8
    Set-Content -Path "$work\reader.ps1" -Value $reader -Encoding UTF8
    $modeFile = Join-Path $work "mode.txt"
    $readFile = Join-Path $work "read.txt"

    $setterProcess = Start-Process powershell -PassThru -WindowStyle Hidden -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$work\setter.ps1`"", "-Client", "`"$client`"", "-Text", $text, "-Out", "`"$modeFile`"")
    $deadline = (Get-Date).AddSeconds(15)
    while (-not (Test-Path $modeFile) -and (Get-Date) -lt $deadline -and -not $setterProcess.HasExited) { Start-Sleep -Milliseconds 200 }
    Assert (Test-Path $modeFile) "Set-SecretClipboard lief nicht durch"
    $mode = Get-Content $modeFile -Raw
    Write-Host "Modus: $mode"

    $readerProcess = Start-Process powershell -PassThru -WindowStyle Hidden -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$work\reader.ps1`"", "-Out", "`"$readFile`"")
    if (-not $readerProcess.WaitForExit(10000)) {
        Stop-Process $readerProcess -Force
        throw "FEHLER: Lesen der Zwischenablage hängt, solange das Skript wartet"
    }
    $read = if (Test-Path $readFile) { Get-Content $readFile -Raw } else { "" }
    Assert ($read -eq $text) "Ein anderes Programm sieht den Text nicht, solange das Skript wartet (gelesen: '$read')"
    Write-Host "ok: anderes Programm liest den Text, während das Skript wartet"
    Write-Host ""
    Write-Host "==== Windows-Zwischenablage: alle Prüfungen bestanden"
} finally {
    if ($setterProcess -and -not $setterProcess.HasExited) { Stop-Process $setterProcess -Force }
    try { Set-Clipboard -Value " " } catch { }
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
exit 0
