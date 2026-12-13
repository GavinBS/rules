# Upgrade a Stash configuration when shard counts change

**Replace both `rule-providers` and `rules` when the list of provider files changes.** A provider refresh downloads only the files already named in your configuration. Existing URLs can still work while the client silently skips rules that moved to new files.

The change from 50,000 to 35,000 rules per file affected two sets.

| Set | Old configuration | New configuration |
| --- | --- | --- |
| Reject | `reject-domain-001` through `-007` | `reject-domain-001` through `-010` |
| Direct | `direct-domain-001` through `-003` | `direct-domain-001` through `-004` |

The old lists miss `reject-domain-008`, `reject-domain-009`, `reject-domain-010` and `direct-domain-004`. Even older configurations may still refer to the retired `reject-domain.yaml` and `direct-domain.yaml` URLs.

1. Back up your configuration. Compare your provider names with `provider_shards` in the latest [publication report](../reports/report.json). Counts can grow or shrink again.
2. Copy both sections from the same revision of [stash.yaml](../stash.yaml) or the [README snippet](../README.md). Keep the provider URLs and the order of all `RULE-SET` entries together. Remove obsolete references. Retain your other settings and check that the policy names match your existing groups.
3. Reload the configuration and refresh providers. Verify that every listed part loads and has a corresponding `RULE-SET` with the expected policy. For a local snapshot, update `stash.yaml` and `rules/` together before [checking routes](query-rules.md).

## Capacity warnings for maintainers

Publication and `python3 scripts/publish_stash_rules.py --check` warn on stderr when a domain file reaches 85% of the limit (29,750 of 35,000 rules). Publication also records warnings in [validation.txt](../reports/validation.txt). Only the last part of a split set is checked because earlier parts are full by design.

The publisher currently splits `direct-domain` and `reject-domain` automatically. For an unsplit set such as `proxy-domain`, the warning gives maintainers time to review the split logic, managed filenames and routing tests. A warning alone leaves names unchanged and does not fail validation. If the published list changes, announce the new part names and the upgrade steps above.
