<#
.SYNOPSIS
  Richtet den SSH-Zugang von diesem Windows-PC zu einem Linux-Server ein – in einem Rutsch.

.DESCRIPTION
  0. Neuer PC: übernimmt auf Wunsch den privaten Schlüssel aus der Zwischenablage (z. B. aus Bitwarden),
     setzt die Dateirechte und leert die Zwischenablage. Ist der Schlüssel auf dem Server schon
     eingetragen, ist danach kein Passwort nötig – auch nicht bei gehärteten Servern.
  1. Nutzt einen vorhandenen SSH-Schlüssel oder erzeugt einen neuen (ed25519).
  2. Trägt den öffentlichen Schlüssel auf dem Server ein – nur wenn nötig, dafür EINMAL das Server-Passwort.
     Für root fragt es zuerst nach einem Benutzer mit sudo-Rechten (oder -SudoUser) und trägt den
     Schlüssel darüber ein – root darf sich danach per Schlüssel anmelden.
  3. Prüft, ob die Anmeldung jetzt ohne Passwort klappt.
  4. Legt in %USERPROFILE%\.ssh\config Kurznamen an: danach genügt "ssh <hostname>" – oder ein
     eigener Name, nach dem das Skript fragt (oder -Alias).
  5. Auf Wunsch: privaten Schlüssel für Bitwarden in die Zwischenablage (ohne Verlauf), danach geleert.

  Funktioniert mit frischen und mit schon eingerichteten Servern und lässt sich gefahrlos wiederholen.
  https://github.com/zerox80/ssh-hardening

.EXAMPLE
  # Ohne Parameter: das Skript fragt nach Server und Benutzer.
  powershell -ExecutionPolicy Bypass -File .\ssh-zugang-einrichten.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\ssh-zugang-einrichten.ps1 -Server 192.0.2.10 -User admin
.EXAMPLE
  .\ssh-zugang-einrichten.ps1 -Server server.example.org -User admin -Port 2222 -Alias web1 -Bitwarden
.EXAMPLE
  # Neuer PC: in Bitwarden den privaten Schlüssel kopieren, dann
  .\ssh-zugang-einrichten.ps1 -Server server.example.org -User admin -Import
.EXAMPLE
  # Als root anmelden (z. B. für Agents), obwohl der Server root kein Passwort erlaubt:
  # der Schlüssel kommt über den Benutzer "admin" (sudo) zu root.
  .\ssh-zugang-einrichten.ps1 -Server 192.0.2.10 -User root -SudoUser admin -Alias agents
#>
[CmdletBinding()]
param(
    # Fehlen -Server oder -User, fragt das Skript im Terminal danach.
    [string] $Server = "",
    [string] $User = "",
    [ValidateRange(1, 65535)] [int] $Port = 22,
    # Eigene Kurznamen; der echte Hostname des Servers und die Adresse kommen automatisch dazu.
    # Ohne -Alias fragt das Skript im Terminal nach einem Namen.
    [string[]] $Alias = @(),
    # Schlüssel über diesen Benutzer (mit sudo-Rechten) eintragen statt mit dem Passwort von -User –
    # z. B. für root, wenn der Server root nicht per Passwort hereinlässt.
    [string] $SudoUser = "",
    [string] $KeyName = "id_ed25519",
    # Privaten Schlüssel aus der Zwischenablage übernehmen (z. B. aus Bitwarden). Ohne den Schalter
    # fragt das Skript nach, wenn noch kein Schlüssel da ist und die Zwischenablage einen enthält.
    [switch] $Import,
    # Privaten Schlüssel ohne Rückfrage für Bitwarden in die Zwischenablage legen.
    [switch] $Bitwarden,
    # Nicht nach Bitwarden fragen.
    [switch] $NoBitwarden,
    # ~/.ssh/config nicht anfassen.
    [switch] $NoConfig
)

$ErrorActionPreference = "Stop"
# Windows PowerShell 5.1 kennt $IsWindows nicht – dort ist es immer Windows.
$OnWindows = ($PSVersionTable.PSEdition -eq "Desktop") -or $IsWindows

function Write-Step([string] $text) { Write-Host ""; Write-Host "==> $text" -ForegroundColor Cyan }
function Stop-WithError([string] $text) { Write-Host ""; Write-Host "ABBRUCH: $text" -ForegroundColor Red; exit 1 }

# Windows-OpenSSH verweigert private Schlüssel und ~/.ssh/config, wenn außer dem Besitzer noch jemand
# Rechte hat – oft vom Profilordner geerbt (z. B. ein Support-Konto): "Bad owner or permissions" bzw.
# "UNPROTECTED PRIVATE KEY FILE". icacls statt Set-Acl: keine Sonderrechte nötig, gibt es auf jedem
# Windows und arbeitet mit SIDs – unabhängig von der Sprache des Systems.
function Set-OwnerOnlyAcl([string] $path) {
    if (-not $OnWindows) {
        # PowerShell 7 unter Linux/macOS: Unix-Rechte genügen
        & chmod 600 $path
        return
    }
    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & icacls $path /reset /Q 2>$null | Out-Null
        & icacls $path /inheritance:r /grant:r "*${sid}:F" "*S-1-5-18:F" /Q 2>$null | Out-Null
        $ok = ($LASTEXITCODE -eq 0)
        # Besitz übernehmen klappt nicht immer (z. B. als Administrator angelegt) – OpenSSH akzeptiert
        # dann auch die Gruppe Administratoren als Besitzer.
        & icacls $path /setowner "*$sid" /Q 2>$null | Out-Null
    } finally {
        $ErrorActionPreference = $previous
    }
    if (-not $ok) {
        Stop-WithError "Rechte für $path ließen sich nicht setzen. Von Hand: icacls `"$path`" /inheritance:r /grant:r `"$($env:USERNAME):F`""
    }
}

# ssh aufrufen und Ausgabe samt Fehlermeldungen einsammeln (nur für Aufrufe ohne Rückfragen).
function Invoke-SshQuiet([string[]] $arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $lines = & ssh @arguments 2>&1 | ForEach-Object { "$_" }
        return [pscustomobject]@{ Code = $LASTEXITCODE; Lines = @($lines) }
    } finally {
        $ErrorActionPreference = $previous
    }
}

function Test-Interactive {
    return [Environment]::UserInteractive -and -not [Console]::IsInputRedirected
}

# Zwischenablage ohne Verlauf (Win+V) und ohne Cloud-Synchronisierung; Rückfall: normale Zwischenablage.
function Set-SecretClipboard([string] $text) {
    if (-not $OnWindows) {
        Set-Clipboard -Value $text
        return "normal"
    }
    try {
        $null = [Windows.ApplicationModel.DataTransfer.Clipboard, Windows.ApplicationModel.DataTransfer, ContentType = WindowsRuntime]
        $package = New-Object Windows.ApplicationModel.DataTransfer.DataPackage
        $package.SetText($text)
        $options = New-Object Windows.ApplicationModel.DataTransfer.ClipboardContentOptions
        $options.IsAllowedInHistory = $false
        $options.IsRoamable = $false
        $done = [Windows.ApplicationModel.DataTransfer.Clipboard]::SetContentWithOptions($package, $options)
        # Ohne Flush liefert Windows den Text erst auf Anfrage über die Nachrichtenschleife dieses
        # Prozesses aus. Die steht still, solange das Skript bei Read-Host wartet – Bitwarden und
        # jedes andere Programm bekämen nichts. Flush legt den Text sofort ab, die Optionen bleiben.
        if ($done) { [Windows.ApplicationModel.DataTransfer.Clipboard]::Flush() }
        if ($done -and ((Get-Clipboard -Raw) -eq $text)) { return "ohne Verlauf und ohne Cloud-Synchronisierung" }
    } catch { }
    Set-Clipboard -Value $text
    return "normal – Achtung: bei eingeschaltetem Zwischenablage-Verlauf (Win+V) dort danach den Eintrag löschen"
}
function Clear-SecretClipboard {
    if (-not $OnWindows) { Set-Clipboard -Value " "; return }
    try {
        $null = [Windows.ApplicationModel.DataTransfer.Clipboard, Windows.ApplicationModel.DataTransfer, ContentType = WindowsRuntime]
        [Windows.ApplicationModel.DataTransfer.Clipboard]::Clear()
    } catch {
        Set-Clipboard -Value " "
    }
}

# Privaten Schlüssel aus beliebigem Text herauslösen und so aufbereiten, wie ssh ihn erwartet:
# nur LF, Base64 neu umbrochen (Bitwarden & Co. liefern ihn manchmal in einer Zeile oder mit CRLF).
# Gibt $null zurück, wenn kein privater Schlüssel im Text steckt.
function ConvertTo-PrivateKeyText([string] $text) {
    if (-not $text) { return $null }
    $t = ($text -replace "`r`n", "`n") -replace "`r", "`n"
    $m = [regex]::Match($t, '(?s)-----BEGIN ((?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY)-----(.*?)-----END \1-----')
    if (-not $m.Success) { return $null }
    $label = $m.Groups[1].Value
    $body = $m.Groups[2].Value
    $lines = New-Object System.Collections.Generic.List[string]
    if ($body -match ':') {
        # Ältere PEM-Schlüssel mit Kopfzeilen (z. B. verschlüsselt): nur Zeilen säubern
        foreach ($line in ($body -split "`n")) { if ($line.Trim()) { $lines.Add($line.Trim()) } }
    } else {
        $b64 = $body -replace '\s', ''
        if (-not $b64) { return $null }
        $width = if ($label -eq 'OPENSSH PRIVATE KEY') { 70 } else { 64 }
        for ($i = 0; $i -lt $b64.Length; $i += $width) { $lines.Add($b64.Substring($i, [Math]::Min($width, $b64.Length - $i))) }
    }
    return "-----BEGIN $label-----`n" + ($lines -join "`n") + "`n-----END $label-----`n"
}
function Get-ClipboardPrivateKey {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { $text = Get-Clipboard -Raw 2>$null } catch { $text = $null } finally { $ErrorActionPreference = $previous }
    return ConvertTo-PrivateKeyText "$text"
}

# Läuft auf dem Server als root (über sudo): trägt den Schlüssel für @USER@ ein und erlaubt root, falls
# nötig, die Anmeldung per Schlüssel (PermitRootLogin prohibit-password – nie per Passwort).
# Gleicher Text wie in ssh-zugang-einrichten.sh. Alles steckt in main(), damit sh das Skript ganz gelesen
# hat, bevor etwas läuft – es kommt über die Standardeingabe.
$SudoScript = @'
set -e
root_login() {
  "$sshd" -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null | awk 'tolower($1) == "permitrootlogin" { print $2 }'
}
main() {
  u='@USER@'
  k=$(echo '@KEY64@' | base64 -d)
  h=$(getent passwd "$u" | cut -d: -f6)
  if [ -z "$h" ]; then echo "ABBRUCH: Benutzer $u gibt es auf dem Server nicht." >&2; exit 1; fi
  f="$h/.ssh/authorized_keys"
  umask 077
  mkdir -p "$h/.ssh"
  touch "$f"
  if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then echo >> "$f"; fi
  grep -qxF -e "$k" "$f" || printf '%s\n' "$k" >> "$f"
  chmod 700 "$h/.ssh"
  chmod 600 "$f"
  chown "$u:$(id -gn "$u")" "$h/.ssh" "$f"
  if command -v restorecon >/dev/null 2>&1; then restorecon -R "$h/.ssh" || true; fi
  echo "Schlüssel für $u eingetragen."
  [ "$u" = root ] || return 0
  sshd=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
  case "$(root_login)" in
    yes|prohibit-password|without-password) echo "root darf sich per Schlüssel anmelden."; return 0 ;;
  esac
  conf=/etc/ssh/sshd_config.d/00-root-login.conf
  mkdir -p /etc/ssh/sshd_config.d
  printf '%s\n' '# Angelegt von ssh-zugang-einrichten (ssh-hardening): root darf sich per Schlüssel anmelden.' 'PermitRootLogin prohibit-password' > "$conf"
  if ! "$sshd" -t; then
    rm -f "$conf"
    echo "ABBRUCH: sshd -t meldet Fehler – $conf wieder entfernt." >&2
    exit 1
  fi
  case "$(root_login)" in
    yes|prohibit-password|without-password) ;;
    *)
      rm -f "$conf"
      echo "ABBRUCH: root bleibt gesperrt (PermitRootLogin $(root_login)). Vermutlich fehlt in /etc/ssh/sshd_config die Zeile 'Include /etc/ssh/sshd_config.d/*.conf' oder ein Match-Block setzt den Wert – dort 'PermitRootLogin prohibit-password' eintragen." >&2
      exit 1 ;;
  esac
  if command -v systemctl >/dev/null 2>&1; then
    for s in ssh sshd; do
      if systemctl is-active --quiet "$s"; then
        systemctl reload "$s" || systemctl restart "$s" || echo "Achtung: $s ließ sich nicht neu laden." >&2
        break
      fi
    done
  else
    service ssh reload 2>/dev/null || service sshd reload 2>/dev/null || echo "Achtung: sshd bitte von Hand neu laden." >&2
  fi
  echo "root darf sich jetzt per Schlüssel anmelden ($conf)."
}
main </dev/null
'@

# Was an der Server-Konsole hilft, wenn root nicht per Passwort herein darf und es keinen sudo-Benutzer gibt.
function Get-RootConsoleHint {
    return @'
Ohne sudo-Benutzer: auf dem Server an der Konsole als root ausführen, danach dieses Skript erneut starten:
  passwd root      # nur falls root kein Passwort hat oder du es nicht kennst
  printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/00-root-login.conf
  sshd -t && (systemctl reload ssh || systemctl reload sshd)
Mit einem Benutzer mit sudo-Rechten geht es ohne Konsole: -SudoUser NAME
'@
}

# Schlüssel über einen anderen Benutzer mit sudo-Rechten für $User eintragen. Das Skript für den Server
# reist Base64-kodiert in der Befehlszeile: keine Anführungszeichen (Windows PowerShell 5.1 reicht sie
# nicht sauber weiter), und die Standardeingabe bleibt frei für die Passwortabfrage von sudo.
function Install-KeyViaSudo([string] $helper) {
    $namePattern = '^[A-Za-z0-9._][A-Za-z0-9._-]*$'
    if ($helper -notmatch $namePattern) { Stop-WithError "Ungültiger Benutzername für -SudoUser: '$helper'" }
    if ($User -notmatch $namePattern) { Stop-WithError "Benutzername '$User' lässt sich über sudo nicht eintragen." }
    if ($helper -eq $User) { Stop-WithError "-SudoUser muss ein anderer Benutzer sein als -User." }
    $keyLine = (($publicKey -split "`n")[0]).Trim()
    $utf8 = New-Object System.Text.UTF8Encoding $false
    $remoteScript = ($SudoScript -replace "`r", "").Replace("@USER@", $User).Replace("@KEY64@", [Convert]::ToBase64String($utf8.GetBytes($keyLine)))
    $encoded = [Convert]::ToBase64String($utf8.GetBytes($remoteScript))
    Write-Step "Schlüssel über $helper@$Server (sudo) für $User eintragen"
    Write-Host "Jetzt das Passwort von $helper eingeben, falls gefragt – erst für die Anmeldung, dann für sudo."
    # -i: hat der Helfer denselben Schlüssel schon, klappt seine Anmeldung ohne Passwort.
    & ssh @baseOptions -t -i $key "$helper@$Server" "echo $encoded | base64 -d | sudo sh"
    if ($LASTEXITCODE -ne 0) {
        Stop-WithError ("Eintragen über $helper fehlgeschlagen. Häufige Gründe: falsches Passwort, $helper hat keine " +
            "sudo-Rechte (Debian/Ubuntu: usermod -aG sudo $helper, Fedora/RHEL: usermod -aG wheel $helper) oder die Meldung darüber.")
    }
    # sshd hat eventuell gerade neu geladen
    Start-Sleep -Seconds 1
}

# ---------------------------------------------------------------- Server und Benutzer
# Eigene Rückfrage statt der knappen Abfrage, die PowerShell bei Pflichtparametern zeigt.
$Server = $Server.Trim()
$User = $User.Trim()
if (Test-Interactive) {
    while (-not $Server) { $Server = "$(Read-Host "Server (Adresse oder Name)")".Trim() }
    while (-not $User) { $User = "$(Read-Host "Benutzer auf dem Server (z. B. root)")".Trim() }
}
if (-not $Server) { Stop-WithError "Kein Server angegeben: -Server ADRESSE" }
if (-not $User) { Stop-WithError "Kein Benutzer angegeben: -User NAME" }

# ---------------------------------------------------------------- OpenSSH vorhanden?
Write-Step "OpenSSH-Client prüfen"
foreach ($tool in "ssh", "ssh-keygen") {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        Stop-WithError "$tool fehlt. Einstellungen -> System -> Optionale Features -> 'OpenSSH-Client' hinzufügen (oder als Administrator: Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0), dann erneut starten."
    }
}
Write-Host "ok"

$profileDir = if ($OnWindows) { $env:USERPROFILE } else { $HOME }
$sshDir = Join-Path $profileDir ".ssh"
$key = Join-Path $sshDir $KeyName
$pub = "$key.pub"
if (-not (Test-Path $sshDir)) { New-Item -ItemType Directory -Path $sshDir | Out-Null }
$target = "$User@$Server"
# -F none: ~/.ssh/config nicht mitlesen – sonst probiert ssh zusätzlich dort hinterlegte Schlüssel
# und meldet fälschlich "schon eingetragen", obwohl dieser Schlüssel fehlt.
$baseOptions = @("-F", "none", "-p", "$Port", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=15")

# ---------------------------------------------------------------- 0. Schlüssel aus der Zwischenablage
$importText = $null
if ($Import) {
    $importText = Get-ClipboardPrivateKey
    if (-not $importText) {
        Stop-WithError "In der Zwischenablage liegt kein privater SSH-Schlüssel. In Bitwarden beim SSH-Schlüssel den privaten Schlüssel kopieren und erneut starten."
    }
} elseif (-not (Test-Path $key) -and (Test-Interactive)) {
    $candidate = Get-ClipboardPrivateKey
    if ($candidate) {
        Write-Host ""
        $answer = Read-Host "In der Zwischenablage liegt ein privater SSH-Schlüssel (z. B. aus Bitwarden). Übernehmen? (J/n)"
        if ($answer -notmatch '^(n|nein|no)$') { $importText = $candidate }
    }
}
if ($importText) {
    Write-Step "Schlüssel aus der Zwischenablage übernehmen"
    $sameAs = { param($path) (Test-Path $path) -and (((Get-Content $path -Raw) -replace "`r", "").Trim() -eq $importText.Trim()) }
    if ((Test-Path $key) -and -not (& $sameAs $key)) {
        # Unter dem Namen liegt schon ein anderer Schlüssel: nie überschreiben. Ohne -KeyName einen
        # eigenen Namen für diesen Server nehmen, z. B. id_ed25519_aufgaben.
        if ($PSBoundParameters.ContainsKey("KeyName")) { Stop-WithError "$key enthält schon einen anderen Schlüssel. Einen anderen -KeyName wählen." }
        $suffix = if ($Alias.Count -gt 0) { $Alias[0] } else { $Server }
        $key = Join-Path $sshDir ("id_ed25519_" + ($suffix -replace '[^A-Za-z0-9_-]', '_'))
        $pub = "$key.pub"
        if ((Test-Path $key) -and -not (& $sameAs $key)) { Stop-WithError "$key enthält schon einen anderen Schlüssel. Mit -KeyName einen freien Namen wählen." }
    }
    $created = $false
    if (-not (Test-Path $key)) {
        [System.IO.File]::WriteAllText($key, $importText, (New-Object System.Text.UTF8Encoding $false))
        $created = $true
    }
    Set-OwnerOnlyAcl $key
    # Öffentlichen Teil aus dem privaten Schlüssel ableiten – prüft zugleich, ob der Text gültig ist.
    $previous = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    $publicLine = & ssh-keygen -y -f $key
    $code = $LASTEXITCODE
    $ErrorActionPreference = $previous
    if ($code -ne 0 -or -not $publicLine) {
        if ($created) { Remove-Item $key -Force }
        Stop-WithError "Der Text in der Zwischenablage ist kein gültiger privater Schlüssel (oder die Passphrase war falsch). Nichts gespeichert."
    }
    [System.IO.File]::WriteAllText($pub, "$(@($publicLine)[0])`n", (New-Object System.Text.UTF8Encoding $false))
    Clear-SecretClipboard
    Write-Host "Gespeichert als $key – Zwischenablage geleert." -ForegroundColor Green
}

# ---------------------------------------------------------------- 1. Schlüssel
Write-Step "Schlüssel $key"
if (Test-Path $key) {
    Write-Host "vorhanden – wird verwendet"
    Set-OwnerOnlyAcl $key
    if (-not (Test-Path $pub)) {
        # Öffentlichen Teil aus dem privaten Schlüssel wiederherstellen
        $previous = $ErrorActionPreference; $ErrorActionPreference = "Continue"
        $publicLine = & ssh-keygen -y -f $key
        $ErrorActionPreference = $previous
        if ($LASTEXITCODE -ne 0 -or -not $publicLine) { Stop-WithError "Öffentlicher Schlüssel $pub fehlt und ließ sich nicht erzeugen." }
        [System.IO.File]::WriteAllText($pub, "$publicLine`n", (New-Object System.Text.UTF8Encoding $false))
    }
} else {
    if (Test-Path $pub) { Stop-WithError "$pub ist da, der private Schlüssel $key fehlt. Datei umbenennen oder -KeyName anders wählen." }
    Write-Host "Neuer Schlüssel. Eine Passphrase ist empfohlen (schützt den Schlüssel, falls jemand an den PC kommt)."
    Write-Host "Ohne Passphrase: zweimal Enter drücken."
    & ssh-keygen -t ed25519 -a 64 -f $key -C "$([Environment]::UserName)@$([Environment]::MachineName)"
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $pub)) { Stop-WithError "Schlüssel konnte nicht erzeugt werden." }
    Set-OwnerOnlyAcl $key
}
$publicKey = (Get-Content $pub -Raw).Trim()
& ssh-keygen -lf $pub

# ---------------------------------------------------------------- 2. Schon eingerichtet?
Write-Step "Verbindung zu $target prüfen"
$probeCommand = "echo schluessel-ok; hostname -s 2>/dev/null || uname -n"
$keyOptions = @("-i", $key, "-o", "IdentitiesOnly=yes", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no")
$first = Invoke-SshQuiet ($baseOptions + $keyOptions + @("-o", "BatchMode=yes", $target, $probeCommand))
if (($first.Lines -join "`n") -match "REMOTE HOST IDENTIFICATION HAS CHANGED") {
    Stop-WithError ("Der Server meldet einen anderen Schlüssel als beim letzten Mal (z. B. neu installiert). " +
        "Ist das erklärbar: alten Eintrag mit  ssh-keygen -R $Server  entfernen (bei Port ${Port}: ssh-keygen -R `"[${Server}]:${Port}`") und neu starten. " +
        "Ist es NICHT erklärbar: nicht verbinden und die IT fragen.")
}
if (($first.Lines -join "`n") -match "Could not resolve|Connection refused|timed out|No route to host") {
    Stop-WithError "Server nicht erreichbar: $($first.Lines -join ' ') – Adresse, Port $Port und Firewall prüfen."
}

if ($first.Code -eq 0 -and $first.Lines -contains "schluessel-ok") {
    Write-Host "Der Schlüssel ist auf dem Server schon eingetragen – kein Passwort nötig." -ForegroundColor Green
    $check = $first.Lines
} else {
    $installed = $false
    # root: Debian/Ubuntu lassen root ab Werk nicht per Passwort herein – darum zuerst nach einem
    # Benutzer mit sudo-Rechten fragen statt nach einem root-Passwort, das sowieso abgelehnt würde.
    if (-not $SudoUser -and $User -eq "root" -and (Test-Interactive)) {
        Write-Host ""
        Write-Host "root darf sich auf vielen Servern nicht per Passwort anmelden (Standard bei Debian/Ubuntu)."
        Write-Host "Dann kommt der Schlüssel über einen Benutzer mit sudo-Rechten zu root – root darf sich danach per Schlüssel anmelden."
        $SudoUser = "$(Read-Host "Benutzer mit sudo-Rechten auf $Server (Enter = mit dem root-Passwort versuchen)")".Trim()
    }
    if (-not $SudoUser) {
        # -------------------------------------------------------- 3. Auf den Server kopieren
        Write-Step "Öffentlichen Schlüssel auf $target eintragen"
        Write-Host "Jetzt das PASSWORT des Server-Benutzers eingeben (nur dieses eine Mal):"
        # Ohne doppelte Anführungszeichen, weil Windows PowerShell 5.1 sie an Programme nicht sauber weiterreicht.
        # Der Schlüssel kommt über die Standardeingabe; Windows-Zeilenenden werden entfernt, doppelte Einträge vermieden.
        $remote = 'umask 077; mkdir -p ~/.ssh; tr -d ''\r'' > ~/.ssh/.ssh-hardening-neu; touch ~/.ssh/authorized_keys; ' +
                  'grep -qxFf ~/.ssh/.ssh-hardening-neu ~/.ssh/authorized_keys || cat ~/.ssh/.ssh-hardening-neu >> ~/.ssh/authorized_keys; ' +
                  'rm -f ~/.ssh/.ssh-hardening-neu; chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys; ' +
                  'command -v restorecon >/dev/null 2>&1 && restorecon -R ~/.ssh; echo eingetragen'
        $publicKey | & ssh @baseOptions -o PubkeyAuthentication=no -o PreferredAuthentications=keyboard-interactive,password $target $remote
        if ($LASTEXITCODE -eq 0) {
            $installed = $true
        } elseif ($User -ne "root") {
            Stop-WithError ("Eintragen fehlgeschlagen. Häufige Gründe: falsches Passwort oder Benutzer; der Server erlaubt " +
                "keine Passwörter mehr (dann den Schlüssel über einen bestehenden Zugang oder die Konsole eintragen).")
        } else {
            # Debian/Ubuntu lassen root ab Werk nicht per Passwort herein (PermitRootLogin prohibit-password).
            Write-Host ""
            Write-Host ("root kam nicht mit Passwort herein: entweder war das Passwort falsch, oder der Server erlaubt root " +
                "keine Anmeldung per Passwort (Standard bei Debian/Ubuntu).") -ForegroundColor Yellow
            Write-Host "Ausweg: den Schlüssel über einen Benutzer mit sudo-Rechten für root eintragen. root darf sich danach per Schlüssel anmelden."
            if (Test-Interactive) {
                $SudoUser = "$(Read-Host "Benutzer mit sudo-Rechten auf $Server (Enter = abbrechen)")".Trim()
            }
            if (-not $SudoUser) { Stop-WithError ("Schlüssel für root nicht eingetragen.`n" + (Get-RootConsoleHint)) }
        }
    }
    if (-not $installed) { Install-KeyViaSudo $SudoUser }

    # ------------------------------------------------------------ 4. Testen
    Write-Step "Anmeldung ohne Passwort testen"
    $previous = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    $check = @(& ssh @baseOptions @keyOptions $target $probeCommand)
    $code = $LASTEXITCODE
    $ErrorActionPreference = $previous
    if ($code -ne 0 -or ($check -notcontains "schluessel-ok")) {
        Stop-WithError "Anmeldung mit Schlüssel klappt noch nicht. Auf dem Server KEINE Härtung ausführen, sonst sperrst du dich aus."
    }
}
Write-Host "Anmeldung mit Schlüssel klappt." -ForegroundColor Green
$remoteHost = $check | Where-Object { $_ -match '^[A-Za-z0-9._-]+$' -and $_ -ne "schluessel-ok" } | Select-Object -Last 1
if ($remoteHost) { $remoteHost = "$remoteHost".Trim() }

# ---------------------------------------------------------------- 5. Kurznamen in ~/.ssh/config
# Ohne -Alias selbst einen Namen aussuchen lassen; Hostname und Adresse kommen wie bei -Alias dazu.
if (-not $NoConfig -and $Alias.Count -eq 0 -and (Test-Interactive)) {
    $suggestion = if ($remoteHost) { $remoteHost } else { $Server }
    while ($true) {
        Write-Host ""
        $answer = "$(Read-Host "Eigener Kurzname für 'ssh NAME', mehrere mit Leerzeichen (Enter = ssh $suggestion genügt)")".Trim()
        if (-not $answer) { break }
        $wanted = @($answer -split '[\s,]+' | Where-Object { $_ })
        $invalid = @($wanted | Where-Object { $_ -notmatch '^[A-Za-z0-9._-]+$' })
        if ($invalid.Count -eq 0) { $Alias = $wanted; break }
        Write-Host "Erlaubt sind Buchstaben ohne Umlaute, Ziffern, Punkt, Unterstrich und Bindestrich: $($invalid -join ', ')" -ForegroundColor Yellow
    }
}
$names = @($Alias + @($remoteHost, $Server)) | Where-Object { $_ -and $_ -match '^[A-Za-z0-9._-]+$' } | Select-Object -Unique
if (-not $NoConfig) {
    Write-Step "Kurznamen in $sshDir\config: $($names -join ', ')"
    $config = Join-Path $sshDir "config"
    $existing = ""
    if (Test-Path $config) { $existing = Get-Content $config -Raw }
    if (-not $existing) { $existing = "" }
    $taken = @($names | Where-Object { $existing -match "(?mi)^\s*Host\s+(.*\s)?$([regex]::Escape($_))(\s|$)" })
    $free = @($names | Where-Object { $taken -notcontains $_ })
    if ($taken.Count -gt 0) { Write-Host "Schon vorhanden und nicht verändert: $($taken -join ', ')" }
    if ($free.Count -gt 0) {
        $block = @(
            "",
            "Host $($free -join ' ')",
            "    HostName $Server",
            "    User $User",
            "    Port $Port",
            "    IdentityFile $key",
            "    IdentitiesOnly yes",
            "    ServerAliveInterval 60",
            ""
        ) -join "`n"
        [System.IO.File]::AppendAllText($config, $block, (New-Object System.Text.UTF8Encoding $false))
        Write-Host "angelegt: $($free -join ', ')"
    }
    Set-OwnerOnlyAcl $config
    $previous = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    & ssh -G $names[0] 2>&1 | Out-Null
    $code = $LASTEXITCODE
    # Ein schon vergebener Name kann auf einen anderen Server zeigen – dann führt "ssh NAME" dorthin.
    $elsewhere = @(foreach ($n in $taken) {
        $resolved = @(& ssh -G $n 2>$null | Where-Object { "$_" -match '^hostname ' } | ForEach-Object { "$_".Substring(9).Trim() })
        if ($resolved.Count -gt 0 -and $resolved[0] -ne $Server) { "$n -> $($resolved[0])" }
    })
    $ErrorActionPreference = $previous
    if ($code -ne 0) { Stop-WithError "ssh kann $config nicht lesen – Inhalt und Rechte der Datei prüfen." }
    if ($elsewhere.Count -gt 0) {
        Write-Host "Achtung, diese Namen zeigen in $config auf einen anderen Server: $($elsewhere -join ', ') – anderen Namen wählen oder den Eintrag dort ändern." -ForegroundColor Yellow
    }
}

# ---------------------------------------------------------------- 6. Bitwarden (optional)
$wantBitwarden = $Bitwarden
# Gerade aus Bitwarden übernommen: nicht noch einmal anbieten
if (-not $Bitwarden -and -not $NoBitwarden -and -not $importText -and (Test-Interactive)) {
    Write-Host ""
    $answer = Read-Host "Privaten Schlüssel für Bitwarden in die Zwischenablage legen? (j/N)"
    $wantBitwarden = $answer -match '^(j|ja|y|yes)$'
}
if ($wantBitwarden) {
    Write-Step "Schlüssel für Bitwarden"
    $mode = Set-SecretClipboard ((Get-Content $key -Raw).Trim())
    Write-Host "Der private Schlüssel liegt in der Zwischenablage ($mode)."
    Write-Host "In Bitwarden: Neues Element -> SSH-Schlüssel -> 'Schlüssel aus Zwischenablage importieren' -> Speichern."
    Write-Host "Mit Passphrase fragt Bitwarden beim Import danach."
    if (Test-Interactive) {
        $null = Read-Host "Enter drücken, wenn gespeichert – danach wird die Zwischenablage geleert"
    } else {
        Start-Sleep -Seconds 60
    }
    Clear-SecretClipboard
    Write-Host "Zwischenablage geleert."
}

# ---------------------------------------------------------------- Fertig
Write-Host ""
if ($NoConfig) {
    Write-Host "Fertig. Verbinden mit:  ssh -i $key -p $Port $target" -ForegroundColor Green
} else {
    foreach ($n in $names) { Write-Host "Fertig. Ab jetzt:  ssh $n" -ForegroundColor Green }
}
Write-Host ""
Write-Host "Fingerabdruck des Servers vergleichen (optional): auf dem Server  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
Write-Host "und hier  ssh-keygen -lF $Server"
Write-Host "Server absichern: server/ssh-haerten.sh (https://github.com/zerox80/ssh-hardening)"
