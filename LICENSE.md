# License scope

Licensing is described by content type. This repository does not grant a single MIT license over all of its contents.

| Content | License |
| --- | --- |
| Original project code in `scripts/`, `tests/` and `.github/workflows/` | MIT, Copyright (c) 2026 Gavin |
| `README.md`, this file and other original project documentation | MIT, excluding quoted third-party content |
| Upstream rules and derived content in `rules/` | Outside this project's MIT grant; see the upstream notices below |
| Upstream source information, rule data and derived content in `stash.yaml`, `config/` and `reports/` | Not automatically licensed under MIT because the generator uses MIT |
| Third-party license texts, including `UPSTREAM-LICENSE.txt` and `LICENSES/ai-proxy-rules-MIT.txt` | Preserved as supplied; not relicensed by this project |

## Original tools and documentation

The original components listed above use the [MIT License](LICENSES/MIT.txt). Retain the applicable copyright and license notices when using, modifying or distributing them. This grant does not cover third-party quotations, copies or derived content.

## Upstream rules and third-party content

The primary rule source is `blackmatrix7/ios_rule_script`. Its retained license is [UPSTREAM-LICENSE.txt](UPSTREAM-LICENSE.txt), a GNU GPL v2 text. Its README also contains statements about permitted uses, republication and deletion deadlines. The materials reviewed do not clearly explain how these statements relate to the license.

Reviewed AI service domains come from `VPSDance/ai-proxy-rules`. Its repository `LICENSE` is an MIT text bearing Copyright (c) 2026 VPSDance; a copy is retained in [LICENSES/ai-proxy-rules-MIT.txt](LICENSES/ai-proxy-rules-MIT.txt). This third-party license is kept separately from the MIT license for this project's original tools. This project does not thereby relicense all sources aggregated by that repository under MIT.

This project records those statements without determining their validity or claiming permission beyond the upstream grant. Other third-party content aggregated upstream remains subject to its respective rights holders' permissions.

Sources, reviewed revisions and unresolved points are recorded in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Confirm the applicable permissions before publicly distributing rules; adding this file or retaining license copies does not itself provide that confirmation.
