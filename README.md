# secret-guard

Secret-Schutz für Claude Code, macOS und Windows. Gedacht als verpflichtendes Plugin für alle Claude-Code-Nutzer bei DSB, verteilt über die Managed Settings der Organisation.

## Was es tut

- **Prompt-Schutz:** Ein Prompt, der nach Token, Passwort oder Schlüssel aussieht, wird angehalten und zurück ins Eingabefeld gelegt. Zusätzlich zu den eigenen Mustern prüft die eingebaute Credential-Erkennung von Claude Code. Ein zweites Enter sendet ihn trotzdem. Dieser Override wird an den Telemetrie-Collector der Organisation gemeldet, nur mit Metadaten (erkanntes Muster, Betriebssystem, Plugin-Version), nie mit dem Prompt.
- **Datei-Schutz:** Claude darf Dateien mit Zugangsdaten (`.env`, `config/local*.{yml,json,js,ts}`, Schlüssel, Credential-Dateien) nicht lesen: im Read- und Grep-Tool, in Bash und in PowerShell, mit `/`- und `\`-Pfaden. Variablennamen, Zählungen und `sed -i` bleiben erlaubt. In `/secrets` lässt sich das pro Session freigeben.
- **Secrets in Befehlen:** `secret get NAME` gibt es nur innerhalb eines Befehls (`"$(secret get NAME)"`). Ein alleinstehendes `secret get` wird abgelehnt. In der Ausgabe von Befehlen, die ein Secret nennen, wird dessen Wert durch `[secret:NAME]` ersetzt. Alle anderen Befehle bleiben unberührt.
- **Ablage:** Kommando `secret` (`ask`, `store`, `get`, `has`, `list`, `delete`, `prune`). macOS: Schlüsselbund, Dienst `claude-secret`, Eingabe per Systemdialog. Windows: Anmeldeinformationsverwaltung (`claude-secret:NAME`), Eingabe per Dialog. JWTs werden nach Ablauf gelöscht.
- **Pane `/secrets`:** gespeicherte Namen, Löschen, neues Secret per Dialog, Freigabe von Secret-Dateien für die Session.
- **Skill `secret-input`:** sagt Claude, wie es Zugangsdaten abfragt und verwendet.

## Installation

Voraussetzung: `git`. Unter Windows Git for Windows (für das Bash-Tool ohnehin empfohlen) und `powershell.exe` 5.1, das bei Windows dabei ist. Das Repo ist öffentlich, ein GitHub-Account ist nicht nötig.

### Zum Testen installieren

Aus einer Shell, gilt danach für alle neuen Claude-Code-Sessions (auch in der Desktop-App und in VS Code):

```
claude plugin install secret-guard --marketplace entrecode/dsb-secret-guard
```

Oder an der Eingabe einer laufenden Claude-Code-Session im Terminal:

```
/plugin install secret-guard --marketplace entrecode/dsb-secret-guard
```

Bei `Add marketplace?` mit `y` bestätigen, dann den Scope `user` mit Enter wählen. Das Plugin ist sofort aktiv.

In der Desktop-App: Plus-Zeichen neben dem Eingabefeld, dann Plugins, Add marketplace mit `entrecode/dsb-secret-guard`, dann Add plugin.

Prüfen, ob es läuft:

- `/secrets` öffnet die Pane „Secrets“.
- Claude bitten, `command -v secret` auszuführen: Der Pfad zeigt ins Plugin.
- Claude bitten, `cat .env` in einem Projekt mit `.env` auszuführen: Die Ablehnung beginnt mit `secret-guard refused this`.

Aktualisieren, abschalten, entfernen:

```
claude plugin marketplace update dsb && claude plugin update secret-guard@dsb
claude plugin disable secret-guard@dsb
claude plugin enable secret-guard@dsb
claude plugin uninstall secret-guard@dsb && claude plugin marketplace remove dsb
```

### Nur für eine Session, ohne Installation

Zum Ausprobieren eines Stands oder zum Entwickeln:

```
git clone https://github.com/entrecode/dsb-secret-guard.git ~/Developer/dsb-secret-guard
claude --plugin-dir ~/Developer/dsb-secret-guard
```

### Zusammen mit ec-workbench

Beide Plugins können gleichzeitig laufen. Gespeicherte Secrets teilen sie sich: Beide nutzen den Schlüsselbund-Dienst `claude-secret`, `secret` und `secret.sh` von ec-workbench sehen dieselben Einträge.

Ab ec-workbench 0.12.0 tritt ec-workbench zurück, sobald secret-guard läuft:

- **Prompt-Schutz und Datei-Schutz** kommen nur von secret-guard. Ein angehaltener Prompt geht mit dem zweiten Enter raus, Ablehnungen beginnen mit `secret-guard refused this`.
- **`/secrets`** öffnet die Pane von secret-guard.
- **Skill `secret-input`** gibt es noch in beiden. Claude nimmt einen davon, beide speichern an derselben Stelle.

ec-workbench aktualisieren:

```
claude plugin marketplace update ec-skills && claude plugin update ec-workbench@ec-skills
```

Mit ec-workbench bis 0.11 laufen Prompt- und Datei-Schutz doppelt: Jedes Plugin hält den Prompt einmal an (bis zu viermal Enter statt zweimal), und `/secrets` öffnet nur eine der beiden Panes. Die Freigabe von Secret-Dateien (Taste `f`) gilt dann nur für das Plugin, dessen Pane offen ist.

### Für alle (Managed Settings)

Organisationsweit über die Managed Settings (claude.ai-Admin-Konsole, Claude Code), erst nach dem Pilot:

```json
{
  "extraKnownMarketplaces": {
    "dsb": { "source": { "source": "github", "repo": "entrecode/dsb-secret-guard" } }
  },
  "enabledPlugins": { "secret-guard@dsb": true }
}
```

## Override-Protokoll

Das Plugin schreibt beim Override ein Event `secret_guard_override` über die eingebaute Telemetrie von Claude Code. Es kommt beim Collector als `claude_code.plugin_event` an, mit `plugin_event_name = secret_guard_override` und den Attributen `plugin_attr.patterns`, `plugin_attr.os` und `plugin_attr.version` (Punkte als `_`, weil die Telemetrie Strings mit Sonderzeichen schwärzt). Ohne konfigurierten Collector wird nichts gesendet, der Override funktioniert trotzdem.

## Windows

Getestet unter Windows 11 (ARM64, deutsch) mit Claude Code 2.1.352, PowerShell 5.1 und Git Bash: Ablage, Dialog, Umlaute, Ablauf von JWTs, Maskierung, Datei-Schutz, Prompt-Schutz und Override-Event.

- Ein Wert darf höchstens 2560 Bytes lang sein (Grenze der Anmeldeinformationsverwaltung). Längere lehnt `secret` ab.
- PowerShell liest Ausgaben in der Codepage der Konsole (meist 850). Enthält ein Wert Zeichen, die es dort nicht gibt (z. B. `€`), bricht `secret get` mit einer Meldung ab. In Git Bash gilt das nicht.

Noch zu prüfen:

- Constrained Language Mode (AppLocker/WDAC) auf einem Firmenrechner: `secret` bricht dann mit einer Meldung ab. Fallback (DPAPI-Datei) folgt, falls nötig.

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
