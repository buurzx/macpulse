# MacPulse

Native macOS system auditor and live telemetry dashboard in **`btop` (Omarchy)** style — built in Rust with `eframe`/`egui` and Retina HiDPI rendering.

MacPulse answers one practical question: *"What non-system processes, ports, network tunnels, and autostart daemons are running on my Mac right now, where did they come from, how much traffic do they use, and do I actually need them?"*

## Features

- **Anti-noise by default:** hides ~150+ built-in Apple system daemons behind a single `[S]` toggle (with smart search hints when a query matches a hidden Apple service).
- **4 correlated layers in one window:**
  1. **Live traffic & network (`1 NET & TRAFFIC`)**: dual-sided Rx/Tx sparkline graph (`nettop`) + active `en*` / `utun*` tunnel badges.
  2. **Non-system load & hygiene (`2 NON-SYSTEM & HYGIENE`)**: non-system CPU/RAM, open external `*` ports, and 4 clickable hygiene counters (`New / ?`, `Orphans`, `Ports`, `Autostart`).
  3. **Processes, ports & daemons (`3 PROCESSES · PORTS · DAEMONS`)**: dense sortable table highlighting external binds (`*:port`), `localhost`, and locked `root` daemons.
  4. **Inspector & attribution (`4 INSPECTOR`)**: `codesign` signer, binary/plist paths, built-in bilingual tool dictionary, custom notes for trusted items, and per-process live traffic sparkline.
- **Leftover / orphan autostart detector:** flags `/Library/LaunchDaemons`, `/Library/LaunchAgents`, and `~/Library/LaunchAgents` entries with missing binaries or deleted `.app` bundles.
- **Safe 2-step actions:** shows the exact shell command before running; moves removed `.plist` files into `~/.macpulse-quarantine/` with restore metadata instead of deleting permanently; strictly disables destructive buttons on Apple system services.
- **Optional Deep Scan (Admin):** runs cleanly without `sudo` by default, with an on-demand `🔒 Deep Scan (Admin)` button (macOS native auth prompt) to inspect `root`-owned sockets and traffic.
- **Bilingual UI (RU / EN) & 3 themes:** instant switch between Russian & English and `Tokyo Night`, `Gruvbox Amber`, and `Obsidian Mono`.

## Build & Run

```bash
# Run tests & lints
./scripts/flow-check.sh

# Build signed native macOS bundle (MacPulse.app)
./scripts/build-app.sh
open MacPulse.app
```

## Keyboard Shortcuts

- `↑` / `↓` — navigate rows
- `/` — focus search
- `K` — request stop process confirmation
- `A` — request remove autostart confirmation
- `T` — mark/unmark as Trusted («Свой»)
- `D` — toggle/run Deep Scan (Admin)
- `S` — toggle hidden Apple system services
- `R` — force refresh
- `L` — switch language (RU / EN)
- `Esc` — cancel confirmation / blur search
