# Start a scan

No setup script is needed: `AGENTS.md` carries the protocol. Prepare the
machine, then send the launch prompt below to Codex.

## 1. Prepare the machine to scan

1. **Codex**: install the app or CLI and sign in with the account that has
   Daybreak Blue access.
2. **Get this repository**:
   - The repository is private. A `git clone` on a possibly compromised
     machine exposes your GitHub credentials.
   - Preferred: download the zip from a trusted machine and copy it over USB.
   - Alternative: a fine-grained, read-only token scoped to this repository
     only, revoked after the scan.
3. **Output directory**: `mkdir ~/security-scan-reports`
   (Windows: `%USERPROFILE%\security-scan-reports`).
4. **Lookup keys** (optional): export `VT_API_KEY` and `ABUSECH_AUTH_KEY`
   before starting Codex. Without them, the agent uses CIRCL hashlookup only.
5. **OS-specific preparation**:
   - macOS: grant Full Disk Access to the terminal or Codex app (System
     Settings > Privacy & Security). Without it, TCC and KnockKnock checks fail.
   - Windows: a non-elevated agent cannot trigger UAC by itself. Enable
     `sudo` (Windows 11 24H2+, Settings > System > For developers), or start
     Codex from an elevated PowerShell. In that case the "start unprivileged"
     rule does not apply; record it in the report.
   - Linux: nothing; the agent asks for `sudo` when needed.
6. **Start Codex in the repository directory** with:
   - model GPT-6 Sol;
   - Daybreak toggle ON;
   - approvals `on-request`;
   - sandbox `workspace-write`, with `~/security-scan-reports` as a writable
     root.

See `README.md` for an example `config.toml` profile. Check the model ID and
key names against your Codex version.

## 2. Launch prompt

Fill the placeholders and send this prompt (in French, the operator language):

```
Lance un scan de compromission de cette machine en suivant AGENTS.md.

Niveau : standard
Contexte : <ex. "un proche a eu accès physique au Mac en octobre" / "ventilateur à fond et pop-ups depuis le 15/11" / "aucun soupçon précis, contrôle de routine">
Logiciels que j'ai installés volontairement et qui peuvent ressembler à des outils suspects : <ex. Tailscale, AnyDesk pour le support familial, Little Snitch>
Lookups de hash : autorisés via <VirusTotal / MalwareBazaar / CIRCL seulement>, après confirmation par batch.

Commence par vérifier que tu peux exécuter des commandes, détecte l'OS, puis annonce le plan de la phase 1 avant de démarrer.
```

The "Contexte" and "Logiciels installés volontairement" fields cut most
back-and-forth and false positives on legitimate remote access tools.

For a `deep` scan, change the level. The agent shows the rootkit warning and
waits for confirmation.

## 3. After the scan

- Read `report.md` in the output directory.
- Run the proposed remediation yourself, after reading it.
- Apply the cleanup commands listed in the "Nettoyage" section.
- Revoke any temporary GitHub token.
