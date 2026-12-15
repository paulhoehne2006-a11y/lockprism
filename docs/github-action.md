# LockPrism GitHub Action

**English** | [Deutsch](#deutsch)

---

## English

The LockPrism composite Action runs the LockPrism Node 22 CLI directly on your GitHub Actions runner, writes a Markdown report to the job summary, and optionally uploads separate CycloneDX 1.6 SBOM and VEX artifacts.

Raw lockfiles remain on the runner and are never uploaded to a third-party service. When `osv` is enabled, only package PURL queries and advisory lookups are sent to `https://api.osv.dev` (in addition to `npm ci` installing the Action's own dependencies on the runner).

### Quickstart

```yaml
name: LockPrism Audit

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6

      - uses: paulhoehne2006-a11y/lockprism@main
        with:
          fail-on: critical
          osv: 'true'
          upload-artifacts: 'true'
```

> For stricter supply-chain pinning, replace `@main` with a full release tag or commit SHA.

### Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `lockfile` | No | `''` | Path to the lockfile (relative to `working-directory` or absolute). When omitted, auto-detects `package-lock.json`, `pnpm-lock.yaml`, or `Cargo.lock` in that order. |
| `working-directory` | No | `'.'` | Directory used to locate or auto-detect the lockfile. |
| `fail-on` | No | `'critical'` | Severity gate threshold: `critical`, `high`, `medium`, or `low` (case-insensitive). |
| `osv` | No | `'true'` | Run a live vulnerability scan against `https://api.osv.dev` (`'true'` or `'false'`). |
| `upload-artifacts` | No | `'true'` | Upload `sbom.cdx.json` and `vex.cdx.json` as the `lockprism-sbom-vex` workflow artifact (`'true'` or `'false'`). |

### Exit Codes

- **`0`**: Audit completed and no finding met or exceeded `fail-on` (or `osv` was `'false'`).
- **`1`**: One or more findings met or exceeded `fail-on`. The job summary is still written and `sbom.cdx.json` / `vex.cdx.json` are still uploaded before the Action fails.
- **`2`**: Invalid input, missing or unreadable lockfile, parse error, or OSV/runtime failure.

### Notes

- **BSI TR-03183-2 v2.1.0 §8.1.14 (SBOM / VEX separation):** The Action generates `sbom.cdx.json` strictly without a `vulnerabilities` key and emits vulnerabilities separately in `vex.cdx.json`, linked to SBOM components via `bom-ref`.
- **Offline mode (`osv: 'false'`):** Because the CLI exits with code `2` when `--fail-on` is passed without `--osv`, setting `osv: 'false'` omits both `--osv` and `--fail-on`. No OSV.dev network requests are made, and no severity gate is evaluated.

---

## Deutsch

[English](#english) | **Deutsch**

Die LockPrism Composite Action führt die LockPrism-CLI (Node 22) direkt auf dem GitHub-Actions-Runner aus, schreibt einen kompakten Markdown-Bericht in die Job Summary und lädt optional getrennte CycloneDX-1.6-SBOM- und -VEX-Artefakte hoch.

Rohe Lockfiles verlassen den Runner nicht und werden an keinen Drittdienst hochgeladen. Bei aktiviertem `osv` werden ausschließlich Paket-PURLs und Advisory-Abfragen an `https://api.osv.dev` gesendet (zusätzlich installiert `npm ci` die eigenen Abhängigkeiten der Action auf dem Runner).

### Schnellstart

```yaml
name: LockPrism Audit

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6

      - uses: paulhoehne2006-a11y/lockprism@main
        with:
          fail-on: critical
          osv: 'true'
          upload-artifacts: 'true'
```

> Für strengeres Supply-Chain-Pinning empfiehlt es sich, `@main` durch einen vollständigen Commit-SHA oder ein Release-Tag zu ersetzen.

### Eingaben (Inputs)

| Input | Pflicht | Standard | Beschreibung |
| --- | --- | --- | --- |
| `lockfile` | Nein | `''` | Pfad zum Lockfile (relativ zu `working-directory` oder absolut). Bleibt es leer, sucht die Action in dieser Reihenfolge nach `package-lock.json`, `pnpm-lock.yaml` und `Cargo.lock`. |
| `working-directory` | Nein | `'.'` | Verzeichnis für die Auflösung bzw. automatische Erkennung des Lockfiles. |
| `fail-on` | Nein | `'critical'` | Schwellenwert für das CI-Gate: `critical`, `high`, `medium` oder `low` (Groß-/Kleinschreibung egal). |
| `osv` | Nein | `'true'` | Live-Schwachstellenscan gegen `https://api.osv.dev` ausführen (`'true'` oder `'false'`). |
| `upload-artifacts` | Nein | `'true'` | Lädt `sbom.cdx.json` und `vex.cdx.json` als Workflow-Artefakt `lockprism-sbom-vex` hoch (`'true'` oder `'false'`). |

### Exit-Codes

- **`0`**: Audit erfolgreich und kein Fund hat `fail-on` erreicht oder überschritten (oder `osv` stand auf `'false'`).
- **`1`**: Mindestens ein Fund hat `fail-on` erreicht oder überschritten. Job Summary und `sbom.cdx.json` / `vex.cdx.json` werden dennoch vor dem Fehlschlag geschrieben bzw. hochgeladen.
- **`2`**: Ungültige Eingabe, fehlendes oder unlesbares Lockfile, Parse-Fehler oder OSV-/Laufzeitfehler.

### Hinweise

- **BSI TR-03183-2 v2.1.0 §8.1.14 (SBOM-/VEX-Trennung):** `sbom.cdx.json` enthält strikt kein `vulnerabilities`-Feld; Schwachstellen werden getrennt in `vex.cdx.json` ausgegeben und über `bom-ref` mit den SBOM-Komponenten verknüpft.
- **Offline-Modus (`osv: 'false'`):** Da die CLI mit Exit-Code `2` abbricht, wenn `--fail-on` ohne `--osv` übergeben wird, lässt `osv: 'false'` sowohl `--osv` als auch `--fail-on` weg. Es erfolgen keine Anfragen an OSV.dev und es wird kein Schweregrad-Gate ausgewertet.
