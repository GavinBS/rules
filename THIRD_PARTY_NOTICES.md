# Third-party sources and licenses

This file records rule sources and upstream licensing statements. It grants no new license to third-party content. See [LICENSE.md](LICENSE.md) for the MIT scope covering original tools and documentation.

## Sources and reviewed revisions

### blackmatrix7/ios_rule_script

- Upstream project: [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script).
- Reviewed commit: `0b6897dc17e0c513d25449c935a9694818e32f0c`.
- The [LICENSE at that revision](https://github.com/blackmatrix7/ios_rule_script/blob/0b6897dc17e0c513d25449c935a9694818e32f0c/LICENSE) is a GNU GPL v2 text. An unchanged copy is retained in [UPSTREAM-LICENSE.txt](UPSTREAM-LICENSE.txt).
- The [README's special statements](https://github.com/blackmatrix7/ios_rule_script/blob/0b6897dc17e0c513d25449c935a9694818e32f0c/README.md#%E7%89%B9%E5%88%AB%E5%A3%B0%E6%98%8E) contain the additional terms summarized below.

### VPSDance/ai-proxy-rules

- Upstream project: [VPSDance/ai-proxy-rules](https://github.com/VPSDance/ai-proxy-rules).
- Reviewed commit: `90a2e0b38aae31065c5c48ca2c90502176473ec2`.
- The [LICENSE at that revision](https://github.com/VPSDance/ai-proxy-rules/blob/90a2e0b38aae31065c5c48ca2c90502176473ec2/LICENSE) is an MIT text bearing Copyright (c) 2026 VPSDance. An unchanged copy is retained in [LICENSES/ai-proxy-rules-MIT.txt](LICENSES/ai-proxy-rules-MIT.txt).
- Its [README](https://github.com/VPSDance/ai-proxy-rules/blob/90a2e0b38aae31065c5c48ca2c90502176473ec2/README.md) describes aggregation of v2fly, blackmatrix7 and other sources. This project does not infer that all aggregated content can be relicensed uniformly under MIT.
- Only rules explicitly reviewed and accepted in [config/ai-supplement.json](config/ai-supplement.json) are added, with source and decision records retained.

These statements record the local upstream files reviewed. The revisions currently used for generation are listed in [config/upstream.json](config/upstream.json). When updating them, review the licenses, special statements and source information at the new revisions.

## Upstream statements requiring clarification

`blackmatrix7/ios_rule_script` includes a GPL v2 license text. Its README also restricts republication through public accounts and self-published media, limits use to study and research, and requires users to complete that study and research and delete the content within 24 hours.

The materials reviewed do not clearly explain how these statements relate to the GPL v2 license. This project records that uncertainty without determining that the additional statements are necessarily valid or invalid, or treating them as additional conditions on its original MIT tools.

Before publicly redistributing rules, confirm the applicable permissions with upstream or the relevant rights holders, seeking legal advice where needed. This file does not indicate that such confirmation has been completed.

Both upstream projects describe rules from other sources. Retaining an upstream license does not grant the right to relicense all aggregated sources; third-party content remains subject to its applicable licenses.

## Project processing and modifications

This project classifies upstream rules by policy, merges and deduplicates them, compacts domain and IP ranges, converts them to Stash format, and adds source sections and explanatory comments. The resulting rules are modified derivatives, not unchanged upstream files.

The AI supplement includes only reviewed service domains: international service domains use the default route, China-based service domains use priority direct routing, and the existing filtering order is preserved. Shared infrastructure, telemetry and new broad IP, ASN, keyword or process rules are not added from that source.

Source paths and checksums are recorded in [reports/source-audit.json](reports/source-audit.json). Generation time, counts and grouping information are in [reports/report.json](reports/report.json). The generator's MIT license does not change the licensing of upstream rules or their derivatives.
