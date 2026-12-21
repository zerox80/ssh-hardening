#!/usr/bin/env bash
# =====================================================================
# Richtet den SSH-Zugang von diesem Linux- oder macOS-Rechner (z. B. Fedora) zu einem Linux-Server ein.
# Gegenstück zu ssh-zugang-einrichten.ps1 für Windows.  https://github.com/zerox80/ssh-hardening
#
#   0. Neuer Rechner: übernimmt auf Wunsch den privaten Schlüssel aus der Zwischenablage (z. B. aus
#      Bitwarden) und leert sie danach. Ist der Schlüssel auf dem Server eingetragen, ist kein Passwort nötig.
#   1. Nutzt einen vorhandenen SSH-Schlüssel oder erzeugt einen neuen (ed25519).
#   2. Trägt den öffentlichen Schlüssel auf dem Server ein – nur wenn nötig, dafür EINMAL das Passwort.
#      Für root fragt es zuerst nach einem Benutzer mit sudo-Rechten (oder -S) und trägt den
#      Schlüssel darüber ein – root darf sich danach per Schlüssel anmelden.
#   3. Prüft, ob die Anmeldung jetzt ohne Passwort klappt.
#   4. Legt in ~/.ssh/config Kurznamen an: danach genügt "ssh <hostname>" – oder ein eigener Name,
#      nach dem das Skript fragt (oder -a).
#   5. Auf Wunsch: privaten Schlüssel für Bitwarden in die Zwischenablage, danach geleert.
#
# Aufruf:
#   bash ssh-zugang-einrichten.sh -s SERVER -u BENUTZER [-p 22] [-a kurzname] [-k id_ed25519] [-S sudo-benutzer] [-i] [-b|-B] [-n]
#     -S  Schlüssel über diesen Benutzer (sudo) eintragen, z. B. für -u root
#     -i  privaten Schlüssel aus der Zwischenablage übernehmen (z. B. aus Bitwarden)
#     -b  Schlüssel ohne Rückfrage für Bitwarden in die Zwischenablage   -B  nicht nach Bitwarden fragen
#     -n  ~/.ssh/config nicht anfassen
# =====================================================================
# Befehle für den Server werden absichtlich lokal zusammengesetzt und dort ausgeführt.
# shellcheck disable=SC2029
set -euo pipefail

server=""
user_name=""
port=22
aliases=()
alias_given=0
key_name="id_ed25519"
key_given=0
sudo_user=""
import_key=0
bitwarden="ask"
no_config=0

usage() {
  echo "Aufruf: $0 -s <server> -u <benutzer> [-p <port>] [-a <kurzname>]... [-k <schlüsselname>] [-S <sudo-benutzer>] [-i] [-b|-B] [-n]" >&2
  exit 2
}

while getopts "s:u:p:a:k:S:ibBnh" opt; do
  case "$opt" in
    s) server="$OPTARG" ;;
    u) user_name="$OPTARG" ;;
    p) port="$OPTARG" ;;
    a) aliases+=("$OPTARG"); alias_given=1 ;;
    k) key_name="$OPTARG"; key_given=1 ;;
    S) sudo_user="$OPTARG" ;;
    i) import_key=1 ;;
    b) bitwarden="yes" ;;
    B) bitwarden="no" ;;
    n) no_config=1 ;;
    *) usage ;;
  esac
done
# Fehlt Server oder Benutzer, im Terminal nachfragen (wie das Windows-Skript)
if [[ -t 0 && -t 1 ]]; then
  [[ -n "$server" ]] || read -r -p "Server (Adresse oder Name): " server
  [[ -n "$user_name" ]] || read -r -p "Benutzer auf dem Server: " user_name
fi
[[ -n "$server" && -n "$user_name" ]] || usage
[[ "$port" =~ ^[0-9]+$ ]] || usage

step() { printf '\n\033[36m==> %s\033[0m\n' "$1"; }
fail() { printf '\n\033[31mABBRUCH: %s\033[0m\n' "$1" >&2; exit 1; }
interactive() { [[ -t 0 && -t 1 ]]; }

# ---------------------------------------------------------------- OpenSSH vorhanden?
step "OpenSSH-Client prüfen"
for tool in ssh ssh-keygen; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool fehlt. Fedora: sudo dnf install -y openssh-clients · Debian/Ubuntu: sudo apt install -y openssh-client"
done
echo "ok"

copy_secret() {
  if [[ -n "${WAYLAND_DISPLAY:-}" ]] && command -v wl-copy >/dev/null; then
    if wl-copy --help 2>&1 | grep -q -- '--sensitive'; then wl-copy --sensitive < "$1"; else wl-copy < "$1"; fi
    echo "wl-copy"
  elif [[ -n "${DISPLAY:-}" ]] && command -v xclip >/dev/null; then xclip -selection clipboard < "$1"; echo xclip
  elif [[ -n "${DISPLAY:-}" ]] && command -v xsel >/dev/null; then xsel --clipboard --input < "$1"; echo xsel
  elif command -v pbcopy >/dev/null; then pbcopy < "$1"; echo pbcopy
  else echo none; fi
}
clear_secret() {
  case "$1" in
    wl-copy) wl-copy --clear ;;
    xclip) printf '' | xclip -selection clipboard ;;
    xsel) xsel --clipboard --clear ;;
    pbcopy) printf '' | pbcopy ;;
  esac
}
# Zwischenablage lesen (dieselben Programme wie beim Kopieren)
paste_clipboard() {
  if [[ -n "${WAYLAND_DISPLAY:-}" ]] && command -v wl-paste >/dev/null; then wl-paste --no-newline 2>/dev/null; echo wl-copy >&3
  elif [[ -n "${DISPLAY:-}" ]] && command -v xclip >/dev/null; then xclip -selection clipboard -o 2>/dev/null; echo xclip >&3
  elif [[ -n "${DISPLAY:-}" ]] && command -v xsel >/dev/null; then xsel --clipboard --output 2>/dev/null; echo xsel >&3
  elif command -v pbpaste >/dev/null; then pbpaste; echo pbcopy >&3
  else return 1; fi
}
# Privaten Schlüssel aus beliebigem Text herauslösen: nur LF, Base64 neu umbrochen (Bitwarden & Co.
# liefern ihn manchmal in einer Zeile oder mit CRLF). Rückgabe 1, wenn kein Schlüssel im Text steckt.
normalize_key() {
  local text label body re width
  text=$(printf '%s' "$1" | tr -d '')
  re='-----BEGIN ((OPENSSH |RSA |EC |DSA )?PRIVATE KEY)-----(.*)-----END ((OPENSSH |RSA |EC |DSA )?PRIVATE KEY)-----'
  [[ "$text" =~ $re ]] || return 1
  label="${BASH_REMATCH[1]}"
  body="${BASH_REMATCH[3]}"
  [[ "${BASH_REMATCH[4]}" == "$label" ]] || return 1
  printf -- '-----BEGIN %s-----
' "$label"
  if [[ "$body" == *:* ]]; then
    # Ältere PEM-Schlüssel mit Kopfzeilen (z. B. verschlüsselt): nur Zeilen säubern
    printf '%s
' "$body" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d'
  else
    width=64
    [[ "$label" == "OPENSSH PRIVATE KEY" ]] && width=70
    printf '%s' "$body" | tr -d ' 	
' | fold -w "$width"
    echo ""
  fi
  printf -- '-----END %s-----
' "$label"
}


ssh_dir="$HOME/.ssh"
key="$ssh_dir/$key_name"
mkdir -p "$ssh_dir"
chmod 700 "$ssh_dir"
target="$user_name@$server"
# -F none: ~/.ssh/config nicht mitlesen – sonst probiert ssh zusätzlich dort hinterlegte Schlüssel
# und meldet fälschlich "schon eingetragen", obwohl dieser Schlüssel fehlt.
base=(-F none -p "$port" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15)
key_opts=(-i "$key" -o IdentitiesOnly=yes -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no)
# Wird absichtlich erst auf dem Server ausgeführt (SC2029 betrifft das hier nicht).
probe='echo schluessel-ok; hostname -s 2>/dev/null || uname -n'

# Läuft auf dem Server als root (über sudo): trägt den Schlüssel für @USER@ ein und erlaubt root, falls
# nötig, die Anmeldung per Schlüssel (PermitRootLogin prohibit-password – nie per Passwort).
# Gleicher Text wie in ssh-zugang-einrichten.ps1. Alles steckt in main(), damit sh das Skript ganz gelesen
# hat, bevor etwas läuft – es kommt über die Standardeingabe.
sudo_script() {
  cat <<'EOF'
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
EOF
}

# Was an der Server-Konsole hilft, wenn root nicht per Passwort herein darf und es keinen sudo-Benutzer gibt.
root_console_hint() {
  cat <<'EOF'
Ohne sudo-Benutzer: auf dem Server an der Konsole als root ausführen, danach dieses Skript erneut starten:
  passwd root      # nur falls root kein Passwort hat oder du es nicht kennst
  printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/00-root-login.conf
  sshd -t && (systemctl reload ssh || systemctl reload sshd)
Mit einem Benutzer mit sudo-Rechten geht es ohne Konsole: -S NAME
EOF
}

# Schlüssel über einen anderen Benutzer mit sudo-Rechten für $user_name eintragen. Das Skript für den
# Server reist Base64-kodiert in der Befehlszeile – die Standardeingabe bleibt frei für sudo.
install_via_sudo() { # Benutzer mit sudo-Rechten
  local helper="$1" name_re='^[A-Za-z0-9._][A-Za-z0-9._-]*$' key64 script encoded
  [[ "$helper" =~ $name_re ]] || fail "Ungültiger Benutzername für -S: '$helper'"
  [[ "$user_name" =~ $name_re ]] || fail "Benutzername '$user_name' lässt sich über sudo nicht eintragen."
  [[ "$helper" != "$user_name" ]] || fail "-S muss ein anderer Benutzer sein als -u."
  key64=$(head -n 1 "$key.pub" | tr -d '\r\n' | base64 | tr -d '\n')
  script=$(sudo_script)
  script=${script//@USER@/$user_name}
  script=${script//@KEY64@/$key64}
  encoded=$(printf '%s\n' "$script" | base64 | tr -d '\n')
  step "Schlüssel über $helper@$server (sudo) für $user_name eintragen"
  echo "Jetzt das Passwort von $helper eingeben, falls gefragt – erst für die Anmeldung, dann für sudo."
  # -i: hat der Helfer denselben Schlüssel schon, klappt seine Anmeldung ohne Passwort.
  ssh "${base[@]}" -t -i "$key" "$helper@$server" "echo $encoded | base64 -d | sudo sh" \
    || fail "Eintragen über $helper fehlgeschlagen. Häufige Gründe: falsches Passwort, $helper hat keine sudo-Rechte (Debian/Ubuntu: usermod -aG sudo $helper, Fedora/RHEL: usermod -aG wheel $helper) oder die Meldung darüber."
  # sshd hat eventuell gerade neu geladen
  sleep 1
}

# ---------------------------------------------------------------- 0. Schlüssel aus der Zwischenablage
import_text=""
clip_tool=""
read_clipboard_key() { # Ausgabe: normalisierter Schlüssel; setzt clip_tool über eine Datei (Subshell)
  local raw
  raw=$(paste_clipboard 3>"$ssh_dir/.clip-tool") || return 1
  normalize_key "$raw"
}
if (( import_key )); then
  import_text=$(read_clipboard_key)     || fail "In der Zwischenablage liegt kein privater SSH-Schlüssel (oder es fehlt ein Programm dafür, Fedora: sudo dnf install -y wl-clipboard). In Bitwarden den privaten Schlüssel kopieren und erneut starten."
elif [[ ! -f "$key" ]] && interactive && candidate=$(read_clipboard_key 2>/dev/null); then
  echo ""
  read -r -p "In der Zwischenablage liegt ein privater SSH-Schlüssel (z. B. aus Bitwarden). Übernehmen? (J/n) " answer
  answer=$(printf '%s' "$answer" | tr '[:upper:]' '[:lower:]')
  [[ "$answer" =~ ^(n|nein|no)$ ]] || import_text="$candidate"
fi
if [[ -f "$ssh_dir/.clip-tool" ]]; then clip_tool=$(cat "$ssh_dir/.clip-tool"); rm -f "$ssh_dir/.clip-tool"; fi
if [[ -n "$import_text" ]]; then
  step "Schlüssel aus der Zwischenablage übernehmen"
  same_as() { [[ -f "$1" ]] && [[ "$(tr -d '' < "$1")" == "$import_text" ]]; }
  if [[ -f "$key" ]] && ! same_as "$key"; then
    # Unter dem Namen liegt schon ein anderer Schlüssel: nie überschreiben.
    (( key_given )) && fail "$key enthält schon einen anderen Schlüssel. Mit -k einen anderen Namen wählen."
    suffix="${aliases[0]-$server}"
    key="$ssh_dir/id_ed25519_${suffix//[^A-Za-z0-9_-]/_}"
    [[ -f "$key" ]] && ! same_as "$key" && fail "$key enthält schon einen anderen Schlüssel. Mit -k einen freien Namen wählen."
    key_opts=(-i "$key" -o IdentitiesOnly=yes -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no)
  fi
  created=0
  if [[ ! -f "$key" ]]; then
    (umask 077; printf '%s
' "$import_text" > "$key")
    created=1
  fi
  chmod 600 "$key"
  # Öffentlichen Teil ableiten – prüft zugleich, ob der Text gültig ist.
  if ! ssh-keygen -y -f "$key" > "$key.pub.neu" 2>/dev/null; then
    rm -f "$key.pub.neu"
    (( created )) && rm -f "$key"
    fail "Der Text in der Zwischenablage ist kein gültiger privater Schlüssel (oder die Passphrase war falsch). Nichts gespeichert."
  fi
  mv -f "$key.pub.neu" "$key.pub"
  [[ -n "$clip_tool" ]] && clear_secret "$clip_tool"
  printf '[32mGespeichert als %s – Zwischenablage geleert.[0m
' "$key"
fi

# ---------------------------------------------------------------- 1. Schlüssel
step "Schlüssel $key"
if [[ -f "$key" ]]; then
  echo "vorhanden – wird verwendet"
  # ssh verweigert private Schlüssel, die andere lesen dürfen ("UNPROTECTED PRIVATE KEY FILE").
  chmod 600 "$key"
  [[ -f "$key.pub" ]] || ssh-keygen -y -f "$key" > "$key.pub" || fail "Öffentlicher Schlüssel fehlt und ließ sich nicht erzeugen."
else
  [[ -f "$key.pub" ]] && fail "$key.pub ist da, der private Schlüssel $key fehlt. Datei umbenennen oder -k anders wählen."
  echo "Neuer Schlüssel. Eine Passphrase ist empfohlen (schützt den Schlüssel, falls jemand an den Rechner kommt)."
  echo "Ohne Passphrase: zweimal Enter drücken."
  ssh-keygen -t ed25519 -a 64 -f "$key" -C "$(id -un)@${HOSTNAME%%.*}"
  [[ -f "$key.pub" ]] || fail "Schlüssel konnte nicht erzeugt werden."
fi
ssh-keygen -lf "$key.pub"

# ---------------------------------------------------------------- 2. Schon eingerichtet?
step "Verbindung zu $target prüfen"
set +e
first=$(ssh "${base[@]}" "${key_opts[@]}" -o BatchMode=yes "$target" "$probe" 2>&1)
first_code=$?
set -e
if grep -q "REMOTE HOST IDENTIFICATION HAS CHANGED" <<<"$first"; then
  if [[ "$port" == 22 ]]; then known="$server"; else known="[$server]:$port"; fi
  fail "Der Server meldet einen anderen Schlüssel als beim letzten Mal (z. B. neu installiert). Ist das erklärbar: ssh-keygen -R '$known' ausführen und neu starten. Ist es NICHT erklärbar: nicht verbinden und die IT fragen."
fi
if grep -Eq "Could not resolve|Connection refused|timed out|No route to host" <<<"$first"; then
  fail "Server nicht erreichbar: $(tr '\n' ' ' <<<"$first")– Adresse, Port $port und Firewall prüfen."
fi

if (( first_code == 0 )) && grep -qx "schluessel-ok" <<<"$first"; then
  printf '\033[32mDer Schlüssel ist auf dem Server schon eingetragen – kein Passwort nötig.\033[0m\n'
  out="$first"
else
  installed=0
  # root: Debian/Ubuntu lassen root ab Werk nicht per Passwort herein – darum zuerst nach einem
  # Benutzer mit sudo-Rechten fragen statt nach einem root-Passwort, das sowieso abgelehnt würde.
  if [[ -z "$sudo_user" && "$user_name" == root ]] && interactive; then
    echo ""
    echo "root darf sich auf vielen Servern nicht per Passwort anmelden (Standard bei Debian/Ubuntu)."
    echo "Dann kommt der Schlüssel über einen Benutzer mit sudo-Rechten zu root – root darf sich danach per Schlüssel anmelden."
    read -r -p "Benutzer mit sudo-Rechten auf $server (Enter = mit dem root-Passwort versuchen): " sudo_user || sudo_user=""
  fi
  if [[ -z "$sudo_user" ]]; then
    # ---------------------------------------------------------- 3. Auf den Server kopieren
    step "Öffentlichen Schlüssel auf $target eintragen"
    echo "Jetzt das PASSWORT des Server-Benutzers eingeben (nur dieses eine Mal):"
    remote='umask 077; mkdir -p ~/.ssh; tr -d '"'"'\r'"'"' > ~/.ssh/.ssh-hardening-neu; touch ~/.ssh/authorized_keys; '
    remote+='grep -qxFf ~/.ssh/.ssh-hardening-neu ~/.ssh/authorized_keys || cat ~/.ssh/.ssh-hardening-neu >> ~/.ssh/authorized_keys; '
    remote+='rm -f ~/.ssh/.ssh-hardening-neu; chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys; '
    remote+='command -v restorecon >/dev/null 2>&1 && restorecon -R ~/.ssh; echo eingetragen'
    if ssh "${base[@]}" -o PubkeyAuthentication=no -o PreferredAuthentications=keyboard-interactive,password \
         "$target" "$remote" < "$key.pub"; then
      installed=1
    elif [[ "$user_name" != root ]]; then
      fail "Eintragen fehlgeschlagen. Häufige Gründe: falsches Passwort oder Benutzer; der Server erlaubt keine Passwörter mehr (dann den Schlüssel über einen bestehenden Zugang oder die Konsole eintragen)."
    else
      # Debian/Ubuntu lassen root ab Werk nicht per Passwort herein (PermitRootLogin prohibit-password).
      printf '\n\033[33mroot kam nicht mit Passwort herein: entweder war das Passwort falsch, oder der Server erlaubt root keine Anmeldung per Passwort (Standard bei Debian/Ubuntu).\033[0m\n'
      echo "Ausweg: den Schlüssel über einen Benutzer mit sudo-Rechten für root eintragen. root darf sich danach per Schlüssel anmelden."
      if interactive; then
        read -r -p "Benutzer mit sudo-Rechten auf $server (Enter = abbrechen): " sudo_user || sudo_user=""
      fi
      [[ -n "$sudo_user" ]] || fail "Schlüssel für root nicht eingetragen.
$(root_console_hint)"
    fi
  fi
  (( installed )) || install_via_sudo "$sudo_user"

  # ------------------------------------------------------------ 4. Testen
  step "Anmeldung ohne Passwort testen"
  out=$(ssh "${base[@]}" "${key_opts[@]}" "$target" "$probe") \
    || fail "Anmeldung mit Schlüssel klappt noch nicht. Auf dem Server KEINE Härtung ausführen, sonst sperrst du dich aus."
  grep -qx "schluessel-ok" <<<"$out" || fail "Anmeldung mit Schlüssel klappt noch nicht. Auf dem Server KEINE Härtung ausführen."
fi
printf '\033[32mAnmeldung mit Schlüssel klappt.\033[0m\n'
remote_host=$(grep -E '^[A-Za-z0-9._-]+$' <<<"$out" | grep -vx "schluessel-ok" | tail -n 1 || true)

# ---------------------------------------------------------------- 5. Kurznamen in ~/.ssh/config
# Ohne -a selbst einen Namen aussuchen lassen; Hostname und Adresse kommen wie bei -a dazu.
if (( ! no_config && ! alias_given )) && interactive; then
  suggestion="${remote_host:-$server}"
  while true; do
    echo ""
    read -r -p "Eigener Kurzname für 'ssh NAME', mehrere mit Leerzeichen (Enter = ssh $suggestion genügt): " answer || answer=""
    # Leere Eingabe zuerst prüfen: ein leeres Array mit set -u mögen ältere Bash-Versionen nicht.
    [[ -n "${answer//[[:space:],]/}" ]] || break
    read -r -a wanted <<<"$(printf '%s' "$answer" | tr ',' ' ')" || true
    invalid=""
    for n in "${wanted[@]}"; do [[ "$n" =~ ^[A-Za-z0-9._-]+$ ]] || invalid+="$n "; done
    if [[ -z "$invalid" ]]; then aliases+=("${wanted[@]}"); break; fi
    echo "Erlaubt sind Buchstaben ohne Umlaute, Ziffern, Punkt, Unterstrich und Bindestrich: $invalid"
  done
fi
names=()
for n in "${aliases[@]+"${aliases[@]}"}" "$remote_host" "$server"; do
  [[ -n "$n" && "$n" =~ ^[A-Za-z0-9._-]+$ ]] || continue
  [[ " ${names[*]-} " == *" $n "* ]] || names+=("$n")
done
if (( ! no_config )); then
  config="$ssh_dir/config"
  step "Kurznamen in $config: ${names[*]}"
  touch "$config"
  chmod 600 "$config"
  free=()
  server_lc=$(printf '%s' "$server" | tr '[:upper:]' '[:lower:]')
  for n in "${names[@]}"; do
    pattern=$(printf '%s' "$n" | sed 's/[.]/\\./g')
    if grep -Eqi "^[[:space:]]*Host[[:space:]]+(.*[[:space:]])?${pattern}([[:space:]]|$)" "$config"; then
      echo "Schon vorhanden und nicht verändert: $n"
      # Ein schon vergebener Name kann auf einen anderen Server zeigen – dann führt "ssh NAME" dorthin.
      resolved=$(ssh -G "$n" 2>/dev/null | awk '$1 == "hostname" { print $2; exit }' | tr '[:upper:]' '[:lower:]' || true)
      if [[ -n "$resolved" && "$resolved" != "$server_lc" ]]; then
        printf '\033[33mAchtung: "%s" zeigt in %s auf %s – anderen Namen wählen oder den Eintrag dort ändern.\033[0m\n' "$n" "$config" "$resolved"
      fi
    else
      free+=("$n")
    fi
  done
  if (( ${#free[@]} )); then
    {
      echo ""
      echo "Host ${free[*]}"
      echo "    HostName $server"
      echo "    User $user_name"
      echo "    Port $port"
      echo "    IdentityFile $key"
      echo "    IdentitiesOnly yes"
      echo "    ServerAliveInterval 60"
    } >> "$config"
    echo "angelegt: ${free[*]}"
  fi
  ssh -G "${names[0]}" >/dev/null || fail "ssh kann $config nicht lesen – Inhalt der Datei prüfen."
fi

# ---------------------------------------------------------------- 6. Bitwarden (optional)
want_bw=0
if [[ "$bitwarden" == yes ]]; then
  want_bw=1
elif [[ "$bitwarden" == ask && -z "$import_text" ]] && interactive; then
  echo ""
  read -r -p "Privaten Schlüssel für Bitwarden in die Zwischenablage legen? (j/N) " answer
  # tr statt ${answer,,}: macOS liefert noch Bash 3.2 mit
  answer=$(printf '%s' "$answer" | tr '[:upper:]' '[:lower:]')
  [[ "$answer" =~ ^(j|ja|y|yes)$ ]] && want_bw=1
fi
if (( want_bw )); then
  step "Schlüssel für Bitwarden"
  tool=$(copy_secret "$key")
  if [[ "$tool" == none ]]; then
    echo "Kein Programm für die Zwischenablage gefunden (Fedora: sudo dnf install -y wl-clipboard)."
    echo "Den privaten Schlüssel anzeigen birgt Risiken (Verlauf, Bildschirmfreigabe)."
    if interactive; then
      read -r -p "Trotzdem hier anzeigen? Dann 'ANZEIGEN' eingeben: " answer
      if [[ "$answer" == ANZEIGEN ]]; then cat "$key"; read -r -p "Enter drücken und danach den Bildschirm leeren (clear)." _; clear; fi
    fi
  else
    echo "Der private Schlüssel liegt in der Zwischenablage ($tool)."
    echo "In Bitwarden: Neues Element -> SSH-Schlüssel -> 'Schlüssel aus Zwischenablage importieren' -> Speichern."
    echo "Mit Passphrase fragt Bitwarden beim Import danach."
    if interactive; then read -r -p "Enter drücken, wenn gespeichert – danach wird die Zwischenablage geleert. " _; else sleep 60; fi
    clear_secret "$tool"
    echo "Zwischenablage geleert."
  fi
fi

# ---------------------------------------------------------------- Fertig
echo ""
if (( no_config )); then
  printf '\033[32mFertig. Verbinden mit:  ssh -i %s -p %s %s\033[0m\n' "$key" "$port" "$target"
else
  for n in "${names[@]}"; do printf '\033[32mFertig. Ab jetzt:  ssh %s\033[0m\n' "$n"; done
fi
echo ""
echo "Fingerabdruck des Servers vergleichen (optional): auf dem Server  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
echo "und hier  ssh-keygen -lF $server"
echo "Server absichern: server/ssh-haerten.sh (https://github.com/zerox80/ssh-hardening)"
