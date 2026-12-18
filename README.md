# secret-guard

Secret-Schutz für Claude Code, macOS und Windows. Gedacht als verpflichtendes Plugin für alle Claude-Code-Nutzer bei DSB, verteilt über die Managed Settings der Organisation.

## Was es tut

- **Prompt-Schutz:** Ein Prompt, der nach Token, Passwort oder Schlüssel aussieht, wird angehalten und zurück ins Eingabefeld gelegt. Zusätzlich zu den eigenen Mustern prüft die eingebaute Credential-Erkennung von Claude Code. Ein zweites Enter sendet ihn trotzdem. Dieser Override wird an den Telemetrie-Collector der Organisation gemeldet, nur mit Metadaten (erkanntes Muster, Betriebssystem, Plugin-Version), nie mit dem Prompt.
- **Datei-Schutz:** Claude darf Dateien mit Zugangsdaten (`.env`, `config/local*.{yml,json,js,ts}`, Schlüssel, Credential-Dateien) nicht lesen: im Read- und Grep-Tool, in Bash und in PowerShell, mit `/`- und `\`-Pfaden. Variablennamen, Zählungen und `sed -i` bleiben erlaubt. In `/secrets` lässt sich das pro Session freigeben.
- **Secrets in Befehlen:** `secret get NAME` gibt es nur innerhalb eines Befehls (`"$(secret get NAME)"`). Ein alleinstehendes `secret get` wird abgelehnt. In der Ausgabe von Befehlen, die ein Secret nennen, wird dessen Wert durch `[secret:NAME]` ersetzt. Alle anderen Befehle bleiben unberührt.
- **Ablage:** Kommando `secret` (`ask`, `store`, `get`, `has`, `list`, `delete`, `prune`). macOS: Schlüsselbund, Dienst `claude-secret`, Eingabe per Systemdialog. Windows: Anmeldeinformationsverwaltung (`claude-secret:NAME`), Eingabe per Windows-Anmeldedialog. JWTs werden nach Ablauf gelöscht.
- **Pane `/secrets`:** gespeicherte Namen, Löschen, neues Secret per Dialog, Freigabe von Secret-Dateien für die Session.
- **Skill `secret-input`:** sagt Claude, wie es Zugangsdaten abfragt und verwendet.

## Installation

Organisationsweit über die Managed Settings (claude.ai-Admin-Konsole, Claude Code):

```json
{
  "extraKnownMarketplaces": {
    "dsb": { "source": { "source": "github", "repo": "entrecode/dsb-secret-guard" } }
  },
  "enabledPlugins": { "secret-guard@dsb": true }
}
```

Einzeln, z. B. für den Pilot, an der Eingabe einer Claude-Code-Session im Terminal:

```
/plugin install secret-guard --marketplace entrecode/dsb-secret-guard
```

Aus einer Shell:

```
claude plugin install secret-guard --marketplace entrecode/dsb-secret-guard
```

In der Desktop-App: Plus-Zeichen neben dem Eingabefeld, dann Plugins, Add marketplace mit `entrecode/dsb-secret-guard`, dann Add plugin.

Voraussetzung: `git`. Unter Windows Git for Windows (für das Bash-Tool ohnehin empfohlen) und `powershell.exe` 5.1, das bei Windows dabei ist.

## Override-Protokoll

Das Plugin schreibt beim Override ein Event `secret_guard_override` über die eingebaute Telemetrie von Claude Code. Es kommt beim Collector als `claude_code.plugin_event` an, mit `plugin_event_name = secret_guard_override` und den Attributen `plugin_attr.patterns`, `plugin_attr.os` und `plugin_attr.version` (Punkte als `_`, weil die Telemetrie Strings mit Sonderzeichen schwärzt). Ohne konfigurierten Collector wird nichts gesendet, der Override funktioniert trotzdem.

## Windows

Die Windows-Teile (`scripts/secret.ps1`, `bin/secret.cmd`) sind noch nicht auf Windows getestet. Zu prüfen:

- Anmeldeinformationsverwaltung per `powershell.exe`: `secret store/get/has/list/delete/prune`
- `Get-Credential`-Dialog: öffnet er im Vordergrund?
- `"$(secret get NAME)"` in Git Bash und im PowerShell-Tool
- Constrained Language Mode (AppLocker/WDAC): `secret` bricht dann mit einer Meldung ab. Fallback (DPAPI-Datei) folgt, falls nötig.

## Entwicklung

```
claude --plugin-dir .          # Session mit dem Plugin aus diesem Ordner
claude plugin validate .
claude plugin test .
```

Aufbau:

| Pfad | Inhalt |
|---|---|
| `.claude-plugin/` | Marketplace `dsb` und Manifest des Plugins `secret-guard` |
| `patterns/` | Erkennungsmuster als Daten, ohne Claude-Code-Abhängigkeit (später auch für Codex) |
| `bin/`, `scripts/` | Kommando `secret` (macOS: bash, Windows: PowerShell) |
| `hooks/` | Claude-Code-Hooks, Pane `/secrets`, Tests |
| `skills/secret-input/` | Skill für Claude |

Konzept und Entscheidungen: Ticket ONE-13068.
