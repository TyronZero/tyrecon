# tyrecon

Finds the subdomains of a website and tells you what to look at first.

Created by **TyZero**, under the **TyZero Security** brand.

[Leer en español](README.es.md)

## What it does

You give it a domain, for example `mycompany.com`. tyrecon looks for the addresses that hang from it (such as `shop.mycompany.com` or `mail.mycompany.com`), checks which ones are online today, and flags signs worth a look: old software, open admin panels, badly configured email records, and more. When it finishes it saves a report as PDF and HTML that you can open and share.

Findings come from automated checks and are not validated manually.

## Use it responsibly

Use tyrecon **only on sites you own or have written permission to assess**. The authors are not responsible for misuse. Read [DISCLAIMER.md](DISCLAIMER.md) before you start.

## Install

You need the package for your system. Its name tells you which one:

| Your computer | Package |
|---|---|
| Linux (most PCs) | `tyrecon_…_linux_amd64.tar.gz` |
| Mac with an Apple chip (M1, M2, M3…) | `tyrecon_…_darwin_arm64.tar.gz` |
| Mac with an Intel chip | `tyrecon_…_darwin_amd64.tar.gz` |
| Windows (most PCs) | `tyrecon_…_windows_amd64.zip` |

Download the package from the official release. **Before extracting or running it**, verify its origin with [GitHub CLI](https://cli.github.com/) (`gh`):

```sh
gh attestation verify FILE --repo tyzero-security/tyrecon --signer-workflow tyzero-security/tyrecon/.github/workflows/release.yml --source-ref refs/tags/vVERSION
```

Replace `FILE` with the exact `.tar.gz` or `.zip` filename and `VERSION` with the release version, for example `0.2.0`. If verification fails or no attestation exists, do not install it. `checksums.sha256` detects damaged downloads, but a checksum delivered with the package does not establish who published it. Older packages have no attestation: build from source or verify a hash received through an independent channel.

### Linux

1. Open a terminal in the folder where you downloaded the package.
2. Unpack it and go into the folder:
   ```sh
   tar -xzf tyrecon_*_linux_*.tar.gz
   cd tyrecon_*_linux_*
   ```
3. Install it:
   ```sh
   ./install.sh
   ```
4. If the final message asks for one more step (adding a folder to your `PATH`), copy and run the line it shows, then open a new terminal.
5. Check that it works: `tyrecon version`

### Mac

Same as Linux, with the `darwin` package:

```sh
tar -xzf tyrecon_*_darwin_*.tar.gz
cd tyrecon_*_darwin_*
./install.sh
```

macOS may still warn that the program lacks Developer ID signing and notarization. The installer no longer explicitly disables download protection. If the system blocks it, wait for a signed macOS release.

### Windows

1. Right-click the `.zip` and choose **Extract All**.
2. Open the folder that was created. Click the address bar at the top, type `powershell` and press Enter.
3. Run the installer:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1
   ```
   (That option only lets this one installer run; Windows blocks scripts by default.)
4. Close the window, open **PowerShell or cmd** again and type: `tyrecon version`

Windows may show "Windows protected your PC" because the executable is not yet code signed. The installer no longer explicitly disables download protection. If the system blocks it, wait for a signed Windows release.
If you would rather not install anything, you can also run it straight from the folder: `.\tyrecon.exe`

### Build it yourself

If you prefer to compile the code (you need [Go](https://go.dev/dl/) 1.27 or newer):

```sh
go build -o tyrecon ./cmd/tyrecon
```

On Linux and Mac, `make install` puts it in `~/.local/bin`.

## Use

1. **Create a folder for your results and go into it.** Reports are saved in the folder you run the program from, so it helps to always use the same one.
   - Linux and Mac: `mkdir -p ~/tyrecon && cd ~/tyrecon`
   - Windows: `mkdir $HOME\tyrecon; cd $HOME\tyrecon`
2. Type `tyrecon` and press Enter. The program screen opens.
3. Type the domain (for example `mycompany.com`) and press Enter. A URL works too. While you type, it shows which domain it will scan.
   The program then asks whether you are authorized to scan it. Answer `s` for the full scan, or `p` to scan without connecting to the ports of the servers its names point to. `esc` goes back.
4. The first time it asks for your name; it appears in the report as the analyst.
5. Wait. You will see live progress. `Esc` cancels and keeps what was already found.
6. When it finishes you see the results. `Tab` switches between **assets**, **findings** and **IPs**; `/` searches; `q` quits.
7. Open the report: inside your folder, under `reports/`, there is a subfolder like `ana-2026-12-07-1430-mycompany.com` (name, date, time and domain, so scans never get mixed up). It holds just four files: `report.pdf` and `report.html` to read, `inventory.csv` for a spreadsheet and `results.json` with all the data.

If you prefer not to use the screen: `tyrecon scan mycompany.com`

There is a [sample report](examples/demo-report.pdf) built from invented data so you can see what it looks like.

### Language

The program and its reports are available in English and Spanish. It follows your system language (`LANG`) and falls back to Spanish. To choose one:

- In the program screen, press `ctrl+l` at any time to switch between Spanish and English.
- `tyrecon --lang en scan mycompany.com` (or `--lang es`) for a single run.
- `language: en` in the configuration file, or `TYRECON_LANG=en` in the environment.

The language of the report is the one active when it is generated, so a saved scan can be regenerated in the other language with `tyrecon --lang en report ID`. The stored data (`results.json`) always keeps the Spanish identifiers, so it does not change with the language. The HTML report adapts to phones and tablets.

## What the results mean

| You will see | It means |
|---|---|
| **vivo** (alive) / confirmed | The name exists and answered during this scan. |
| **candidato** (candidate) | A source mentioned it, but it could not be confirmed today. |
| **nxdomain** / no resolution | It no longer exists, or could not be checked. |
| **Riesgo** (risk) alta / media / baja | A hint about what to look at first. It is not an official rating. |

A risky open port (for example Redis or a database) is shown as **confirmed** when tyrecon read the service's own greeting, and as **unconfirmed** when the port merely accepted a connection. Some addresses accept connections on every port (a firewall or proxy that answers for everything); tyrecon marks them as *catch-all*, keeps their ports but does not trust them, and reports one medium finding instead of many high ones.

Behind a VPN, NAT or virtual machine the system resolver can time out for most names. Use `tyrecon scan example.com --dns 1.1.1.1,8.8.8.8` (or `dns:` in the configuration) to use your own resolvers for the whole scan; without it, tyrecon slows down by itself when timeouts pile up and, if the system resolver fails in bulk, retries only the failed names once against public resolvers. Repetitive technical errors (timeouts, Cloudflare 52x) are grouped in a final "Resumen técnico" of the reports; `results.json` and `inventory.csv` keep all of them.

### If the connection drops

tyrecon checks that you are online before a `passive` or `standard` scan and watches the connection during the port, web and declared-range phases. If it drops, the phase waits (up to `--espera-red`, 60 seconds by default; `0` does not wait) and re-checks only what failed. What could not be checked is never reported as closed or as "no web service": the scan ends `parcial` and the first limitation says what is missing. A target that simply filters your probes is not a lost connection. If your network blocks the public test destinations, tyrecon uses your DNS resolvers as the reference instead. A source that failed is tried once more when you resume. On Windows the checkpoint folder must belong to your user; its access list is not inspected beyond that. After every clean phase a checkpoint is saved next to the history database (`--sin-checkpoint` disables it); if the process was killed, Ctrl+C'd or the connection did not return, continue with `tyrecon scan example.com --reanudar` (or `--reanudar=ID`). A checkpoint older than 24 hours is flagged as possibly stale.

The **scan status** can be *completo* (complete), *completo con avisos* (complete with notices), *parcial* (partial) or *interrumpido* (interrupted). *Complete with notices* is common: one public source (often an archive such as crt.sh or Wayback) was down, but the others worked, so the result is reliable; the report says which source failed. *Partial* means that every source failed, the DNS resolver mostly did not answer (half or more of at least 20 queries), the root domain does not exist (NXDOMAIN) and no assets are known (probably a typo), or some names could not be checked in time, so something may be missing.

## Update

There is no update server. For a new attested release, install [GitHub CLI](https://cli.github.com/) and download the package from the official release.

Run:

```sh
tyrecon update tyrecon_VERSION_system_architecture.tar.gz
```
On Windows, use the `.zip`. The command verifies the repository, release workflow and version tag attestation before running the new binary. If verification fails, it does not update. For an unattested package and a hash obtained **through a channel independent of the download**, you can use `--sha256 THE_FINGERPRINT`; a hash published next to the package does not establish its origin.

It keeps the previous version; to go back: `tyrecon update --rollback`. Your history and settings are not touched.

## Uninstall

- **Linux and Mac:** delete `~/.local/bin/tyrecon` (and `tyrecon.old` if it exists).
- **Windows:** delete the folder `%LOCALAPPDATA%\tyrecon` and remove it from the `PATH` in *Settings → Environment variables*.
- Your reports and history (`reports/` and `.tyrecon/`) are in the folder where you ran the program; delete them if you no longer want them.

## Common problems

- **"tyrecon" is not recognized as a command:** close the terminal and open a new one. If it still fails, the installer told you about a final `PATH` step; repeat it.
- **Accents or the logo look wrong on Windows:** use **Windows Terminal** instead of the classic cmd window.
- **The screen moves too much:** `TYRECON_NO_MOTION=1` turns the animations off.
- **Windows or macOS blocks the program:** see the install steps for your system above.

## Project status

Version 0.2.0 (preview). It has been tested thoroughly on Linux. On Windows it has been checked to build, and the scan, reports and update work under the Wine emulator, but not on a real Windows yet. On macOS it has only been checked to build. If something fails on your system, tell us (see [SECURITY.md](SECURITY.md) for security problems and [CONTRIBUTING.md](CONTRIBUTING.md) for everything else).

## More information

- [Technical reference](docs/technical.md): commands, configuration, what each scan does and environment variables.
- [Testing and platform support](docs/verification.md) and the [roadmap](ROADMAP.md).
- License: [GNU AGPL-3.0](LICENSE). Dependencies keep their own licenses in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
