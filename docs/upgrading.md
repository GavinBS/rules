# Upgrade to the 14 Stash business policies

Replace both `rule-providers` and `rules` from the same revision of [stash.yaml](../stash.yaml) or the [README snippet](../README.md). A provider refresh only updates URLs already listed in your configuration.

1. Back up your configuration. Create the 14 business groups from the [policy guide](policy-groups.md), or adjust the new rule targets to use your existing group names. The default name for the general overseas group is `Proxy`. Stash supplies `DIRECT` and `REJECT`.
2. Replace both configuration sections. This also retires the old AI priority `AND` rule. Personal AI and general overseas overrides now use `priority-ai-domain` and `priority-proxy-domain`.
3. Replace all `direct-domain-*` references with the published `china-domain-*` parts. The old `direct-priority-*` and remaining `direct-*` files are retired. The new configuration assigns mainland DNS and Apple time services to built-in `DIRECT`, foreign China sites to their dedicated groups, and domestic traffic to `China`.
4. Reload the configuration and refresh providers. Compare the shard names with `provider_shards` in the [publication report](../reports/report.json). For a local snapshot, update the configuration and the `rules/` directory together before [checking routes](query-rules.md).

## Domain shard capacity

The publisher splits `china-domain` and `reject-domain` at 35,000 rules per file. Numbered files keep their original rule position and payload order. Replace both configuration sections again if a part is added, removed, or renamed.

Publication and `python3 -B scripts/publish_stash_rules.py --check` warn when an unsplit domain provider, or the final part of a split provider, reaches 29,750 rules (85% of the limit). See [validation.txt](../reports/validation.txt).
