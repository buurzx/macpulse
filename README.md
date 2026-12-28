<div align="center">

<img src="assets/icon.png" alt="MacPulse App Icon" width="128" height="128" />

# MacPulse

**Know every non-system process, listening port, VPN tunnel, and forgotten daemon running on your Mac.**

A fast, native macOS system auditor & live telemetry dashboard in `btop` aesthetic — built with **Rust** + **egui** for crisp Retina rendering and zero bloat.

<p>
  <img src="https://img.shields.io/badge/macOS-13%2B%20Apple%20Silicon%20%26%20Intel-0c0f17?style=flat-square&logo=apple&logoColor=7dcfff" alt="macOS 13+" />
  <img src="https://img.shields.io/badge/Rust-2024%20Edition-0c0f17?style=flat-square&logo=rust&logoColor=e0af68" alt="Rust" />
  <img src="https://img.shields.io/badge/UI-EN%20%2F%20RU-0c0f17?style=flat-square&color=151b2b" alt="Bilingual EN/RU" />
  <img src="https://img.shields.io/badge/Telemetry-Zero%20%2F%20100%25%20Local-0c0f17?style=flat-square&color=151b2b" alt="Zero Telemetry" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-0c0f17?style=flat-square&color=151b2b" alt="MIT License" /></a>
</p>

<p>
  <a href="#why-macpulse">Why MacPulse?</a> ·
  <a href="#features">Features</a> ·
  <a href="#themes--languages">Themes & Languages</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#keyboard-shortcuts">Shortcuts</a> ·
  <a href="#privacy--safety">Privacy & Safety</a>
</p>

<br />

<img src="assets/macpulse-tokyo-en.png" alt="MacPulse live dashboard in Tokyo Night theme" width="100%" />

</div>

---

## Why MacPulse?

macOS makes it surprisingly hard to answer a simple hygiene question:
> *"What non-Apple software is quietly running on my Mac right now, what ports or tunnels does it hold open, where did it come from, and do I still need it?"*

- **Activity Monitor** drowns you in 500+ `com.apple.*` system processes, hides `launchd` plists, and gives zero attribution for forgotten daemons.
- **CLI tools** (`ps`, `lsof`, `nettop`, `launchctl`, `ifconfig`, `codesign`) each show one tiny slice of the truth.
- **Uninstalled apps leave ghosts behind** — old VPN clients, updaters, and helper daemons often stay registered in `/Library/LaunchDaemons` with `KeepAlive = true` years after you drag the `.app` to the Trash.

**MacPulse** correlates all four layers — processes, listening ports, network tunnels, and autostart definitions — into a single keyboard-friendly native window.

---

## Features

| Capability | What it does |
| :--- | :--- |
| **Apple Noise Filter** | Hides 500+ built-in Apple daemons behind one `[S]` toggle so you focus on third-party software. Smart `/` search still tells you when a query matches hidden Apple items. |
| **Collapsible Process Groups** | Automatically groups multi-process apps (`Chrome Helper ×12`, `VS Code Helper ×6`) with summed CPU/RAM/traffic and surfaced port badges — click any group (or press `→` / `←`) to unfold individual PIDs. |
| **4-Layer Live Audit** | Correlates `ps`, `nettop` live Rx/Tx, `lsof` listening ports (`*:port` external binds vs `127.0.0.1`), `utun*` VPN tunnels, `LaunchDaemons` / `LaunchAgents` / `SMAppService` / `crontab`, and `codesign` signatures. |
| **Smart Interface Chips** | Filters out empty system `utun` noise to show real active interfaces (`en0`, WireGuard/VPN tunnels). Hover for IP, peer, and owning process; click to filter the process table. |
| **Orphan & Leftover Detector** | Flags `/Library/LaunchDaemons`, `/Library/LaunchAgents`, and `~/Library/LaunchAgents` entries pointing to deleted `.app` bundles or missing binaries. |
| **Safe 2-Step Quarantine** | Shows a clean, human-readable 2-line command preview before executing. Removed `.plist` files are **quarantined** to `~/.macpulse-quarantine/` with restore metadata instead of permanently deleted. |
| **Optional Deep Scan (Admin)** | Runs completely unprivileged by default. Click **Deep Scan (Admin)** whenever you want macOS native auth to unlock `root`-owned sockets and traffic. |
| **Attribution & Trust Notes** | Built-in bilingual dictionary for common macOS/dev/VPN tools plus local **Mark Trusted** status and custom 1-line notes (`~/.config/macpulse/state.json`). |

---

## Themes & Languages

Switch seamlessly between **3 carefully crafted themes** (`Tokyo Night`, `Gruvbox Amber`, `Obsidian Mono`) and **English / Russian** (`L`) at any time.

<table>
  <tr>
    <td align="center" width="50%">
      <img src="assets/macpulse-gruvbox-en.png" alt="MacPulse Gruvbox Amber theme (EN)" width="100%" />
      <br />
      <sub><b>Gruvbox Amber</b> · English UI</sub>
    </td>
    <td align="center" width="50%">
      <img src="assets/macpulse-mono-ru.png" alt="MacPulse Obsidian Mono theme (RU)" width="100%" />
      <br />
      <sub><b>Obsidian Mono</b> · Russian UI (RU/EN toggle)</sub>
    </td>
  </tr>
</table>

---

## Quick Start

### Prerequisites
- **macOS 13+** (Apple Silicon or Intel)
- **Rust toolchain** ([rustup.rs](https://rustup.rs/)) & Xcode Command Line Tools (`xcode-select --install`)

### Build `MacPulse.app` (Recommended)

```bash
git clone https://github.com/buurzx/macpulse.git
cd macpulse

# Builds optimized release binary + native MacPulse.app bundle with icon
./scripts/build-app.sh

# Launch the app
open MacPulse.app
```

Want MacPulse in your Applications folder and Spotlight?

```bash
cp -R MacPulse.app /Applications/
```

### Run from Cargo / Run Tests

```bash
# Run directly in release mode
cargo run --release

# Run formatting, clippy (-D warnings), and full test suite
./scripts/flow-check.sh
```

---

## Keyboard Shortcuts

| Key | Action |
| :---: | :--- |
| `↑` / `↓` | Navigate processes and groups |
| `→` / `←` | Expand / collapse selected process group |
| `/` | Focus instant search (name, port, interface, plist, binary) |
| `S` | Toggle hidden Apple system services |
| `L` | Switch interface language (`EN` / `RU`) |
| `T` | Mark / unmark selected item as Trusted |
| `K` | Request 2-step confirmation to stop selected process |
| `A` | Request 2-step confirmation to remove autostart & quarantine `.plist` |
| `D` | Trigger / toggle `Deep Scan (Admin)` |
| `R` | Force immediate snapshot refresh |
| `Esc` | Cancel pending confirmation or unfocus search |

---

## Privacy & Safety

- **100% local & offline:** zero telemetry, zero analytics, zero outbound network calls.
- **No intrusive macOS permissions:** works out of the box without Full Disk Access, Accessibility, or Screen Recording prompts.
- **Apple system guardrails:** destructive actions (`Stop`, `Remove autostart`) are strictly locked on built-in Apple services.
- **Reversible quarantine:** removing a classic `.plist` executes `launchctl bootout` and atomically moves the file into `~/.macpulse-quarantine/` with metadata so you can always inspect or restore it.
- **Modern `SMAppService` honesty:** for Login Items embedded inside `.app` bundles, MacPulse opens **System Settings → Login Items** directly instead of attempting brittle workarounds.

---

## Project Structure

```text
src/
├── collect/        # macOS collectors: ps, nettop, lsof, ifconfig, launchd, crontab, codesign
├── audit/          # orphan/leftover detector, EN/RU tool dictionary, verdicts, local state.json
├── actions.rs      # safe 2-step action planner, Deep Scan, and confirmation summaries
├── quarantine.rs   # hardened atomic plist quarantine & launchctl bootout helper
└── ui/             # native egui/eframe dashboard (telemetry, grouped table, inspector, themes, i18n)
scripts/
├── build-app.sh    # release build + MacPulse.app packaging with .icns icon
└── flow-check.sh   # fmt, clippy (-D warnings), and test suite
```

## License

Released under the [MIT License](LICENSE).
