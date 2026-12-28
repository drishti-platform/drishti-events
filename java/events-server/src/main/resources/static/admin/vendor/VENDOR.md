<!-- Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>. All rights reserved. Drishti Events. Proprietary: see LICENSE. -->
# Vendored libraries of the admin screen

Nothing is loaded from a CDN: every script and style sheet of the admin page is served by this server from this folder.

| Name | Version | Licence | Source | Files | Why |
|---|---|---|---|---|---|
| Drishti Elements | 4.2.1 | proprietary (same owner) | drishti-elements, `python3 tools/elements/cli.py pack --libs grid-view --out <here>/drishti-elements/4.2.1` (commit dfdb877e, the 4.2.1 release preparation) | `drishti-elements.js`, `drishti-elements.css`, `drishti-elements-pack.json` (SHA-384 of each), `vendor/codemirror/` (read at run time by the inputs library; MIT, its LICENSE beside it) | the grids of the admin screen |

To refresh: run the pack command from a drishti-elements checkout of the wanted release, replace the version folder, and update the two
addresses in `admin/index.html` and this table.
