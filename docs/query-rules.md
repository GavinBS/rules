# Look up a routing rule

The native `rule-query` CLI and the macOS **Rule Lookup** app now live in the separate `rule-lookup` repository. The old Python query script and preview window have been retired. Rule generation, validation and publication run independently of the lookup tool.

If the two projects are checked out side by side, run this command from the root of the rules checkout to try a lookup without installing the CLI.

```sh
cargo run --offline --locked --manifest-path ../rule-lookup/Cargo.toml -- --root . --no-cache baidu.com
```

With the standalone CLI installed, run `rule-query --set-root .` here to remember this folder. In the app, right-click the menu bar icon and choose **Choose Rules Folder…** (选择规则目录…). Select the folder that contains both `stash.yaml` and `rules/`. Keep these files together when updating a snapshot.

To see all known matches and skipped conditions, run `rule-query --details github.com`. The static result can differ from a live Stash decision when process, DNS, ASN or GeoIP information is unavailable.
