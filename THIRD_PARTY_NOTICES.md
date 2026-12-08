# Third-party notices

tyrecon's original code is proposed under GNU AGPL-3.0. The dependencies below retain their own copyrights and licenses. This inventory reflects the current `go.mod`; the license files in each module remain authoritative. Before public release, bundle all required notices and validate the final binary SBOM. No third-party code is relicensed by this project.

| Module | Version | License observed in local module |
|---|---:|---|
| github.com/spf13/cobra | 1.10.2 | Apache-2.0 |
| github.com/spf13/pflag | 1.0.9 | BSD-3-Clause |
| github.com/phpdave11/gofpdf | 1.4.3 | MIT |
| golang.org/x/net | 0.62.0 | BSD-3-Clause |
| golang.org/x/text | 0.43.0 | BSD-3-Clause |
| golang.org/x/sys | 0.49.0 | BSD-3-Clause |
| gopkg.in/yaml.v3 | 3.0.1 | MIT and Apache-2.0 as documented |
| modernc.org/sqlite | 1.52.0 | BSD-3-Clause; bundled SQLite is public domain per SQLITE-LICENSE |
| modernc.org/libc | 1.72.3 | BSD-3-Clause |
| modernc.org/mathutil | 1.7.1 | BSD-3-Clause |
| modernc.org/memory | 1.11.0 | BSD-3-Clause |
| github.com/dustin/go-humanize | 1.0.1 | MIT |
| github.com/google/uuid | 1.6.0 | BSD-3-Clause |
| github.com/inconshreveable/mousetrap | 1.1.0 | Apache-2.0 |
| github.com/mattn/go-isatty | 0.0.20 | MIT |
| github.com/ncruces/go-strftime | 1.0.0 | MIT |
| github.com/remyoudompheng/bigfft | 0.0.0-20230129092748-24d4a6f8daec | BSD-3-Clause |
| github.com/charmbracelet/bubbletea | 1.3.11 | MIT |
| github.com/charmbracelet/bubbles | 0.21.1 | MIT |
| github.com/charmbracelet/lipgloss | 1.1.1 | MIT |
| github.com/charmbracelet/colorprofile | 0.4.1 | MIT |
| github.com/charmbracelet/x/ansi | 0.11.5 | MIT |
| github.com/charmbracelet/x/cellbuf | 0.0.15 | MIT |
| github.com/charmbracelet/x/term | 0.2.2 | MIT |
| github.com/atotto/clipboard | 0.1.4 | BSD-3-Clause |
| github.com/aymanbagabas/go-osc52/v2 | 2.0.1 | MIT |
| github.com/clipperhouse/displaywidth | 0.9.0 | MIT |
| github.com/clipperhouse/stringish | 0.1.1 | MIT |
| github.com/clipperhouse/uax29/v2 | 2.5.0 | MIT |
| github.com/erikgeiser/coninput | 0.0.0-20211004153227-1c3628e74d0f | MIT |
| github.com/lucasb-eyer/go-colorful | 1.3.0 | MIT (per license text) |
| github.com/mattn/go-localereader | 0.0.1 | MIT, Copyright (c) 2022 Yasuhiro Matsumoto; license text verified upstream (the module archive omits the file) |
| github.com/mattn/go-runewidth | 0.0.19 | MIT |
| github.com/muesli/ansi | 0.0.0-20230316100256-276c6243b2f6 | MIT |
| github.com/muesli/cancelreader | 0.2.2 | MIT |
| github.com/muesli/termenv | 0.16.0 | MIT |
| github.com/rivo/uniseg | 0.4.7 | MIT |
| github.com/xo/terminfo | 0.0.0-20220910002029-abceb7e1c41e | MIT |

The direct dependencies inspected locally use MIT, BSD-3-Clause, Apache-2.0 or the YAML project's documented dual license. This is a technical inventory, not a legal opinion on final AGPL compatibility. The binary SBOM and notices must be rechecked before publication.
