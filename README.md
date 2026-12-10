# switch-audit

Liest HPE/Aruba-Switches per SSH aus (**nur `show`-Befehle, ändert nichts**) und erstellt:

- `bericht.md`: Auffälligkeiten (Schleifen-Hinweise, Spanning Tree, Port-Fehler, Halbduplex, Port-Flapping, PoE, Firmware), Verbindungen zwischen Switches
- `topologie.csv`: welcher Switch über welchen Port mit wem verbunden ist, mit Geschwindigkeit (LLDP)
- `inventar.csv`: Modell, Seriennummer, Firmware, Standort
- `raw/`: alle Ausgaben unverändert

Unterstützt: ArubaOS-Switch (z. B. 2530) = `arubaos`, AOS-CX (z. B. 6000/6100) = `aoscx`.

## Installation / Update (PowerShell als Administrator)

```powershell
irm https://raw.githubusercontent.com/ichabot/switch-audit/main/install.ps1 | iex
```

Installiert nach `C:\Tools\switch-audit`, bei Bedarf mit Python 3.12 (kein Neustart). `switches.csv` und `runs\` bleiben bei Updates erhalten.

### Offline / gefiltertes Netz (z. B. Sophos blockt python.org/pypi)

Wenn die Firewall den Download von python.org oder pypi.org sperrt, ein Offline-Paket
(Python-Installer + netmiko-Wheels + Skripte) auf einem Rechner mit Internet bauen:

```powershell
py -m pip download netmiko==4.4.0 --dest wheelhouse --only-binary=:all: --python-version 3.12 --implementation cp --abi cp312 --platform win_amd64 --platform any
```

Dazu `python-3.12.x-amd64.exe` von python.org, die Skriptdateien und `install-offline.ps1`
in denselben Ordner legen, alles auf den Zielserver kopieren und dort als Administrator:

```powershell
.\install-offline.ps1
```

## Benutzung

Beim Start fragt das Skript einen oder mehrere SSH-Zugänge ab (Benutzer + Passwort, verdeckt). Mehrere Zugänge werden pro Switch der Reihe nach probiert, bis einer passt – nützlich, wenn nicht überall derselbe Zugang gilt. Der passende Zugang steht später im Bericht in der Spalte „Zugang". Nur eigene, bekannte Zugänge verwenden; nach wenigen Fehlversuchen sperren manche Switches den Login kurz, deshalb wartet das Skript nach einem Fehlschlag kurz. Zugänge werden nicht gespeichert.

1. Switches in `C:\Tools\switch-audit\switches.csv` eintragen (`name,ip,typ`)
2. Testlauf: `C:\Tools\switch-audit\run.cmd --only SW-01 CORE-01`
3. Alle: `C:\Tools\switch-audit\run.cmd`, nach 20–30 min erneut, damit der Bericht zeigt, was sich verändert hat

Ergebnisse: `C:\Tools\switch-audit\runs\<Datum_Uhrzeit>\`

`switches.csv` und `runs\` enthalten Kundendaten und werden per `.gitignore` nie eingecheckt.
