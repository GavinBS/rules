# Look up a routing rule

The separate **RuleTrace** project provides the offline `ruletrace` CLI, a Linux KDE Plasma client and a macOS menu bar app. Building and publishing rules here requires none of these tools.

## Install or try the tool

With a recent stable Rust toolchain and a `ruletrace` checkout next to this repository, run these commands from the rules repository root.

```sh
# Try one lookup without installing the CLI or building a lookup index.
cargo run --offline --locked --manifest-path ../ruletrace/Cargo.toml -- --root . --no-cache baidu.com

# Install the CLI on Linux or macOS.
cargo run --release --offline --locked --manifest-path ../ruletrace/Cargo.toml -- --install-cli
export PATH="$HOME/.local/bin:$PATH"
```

If you have a Linux CLI or macOS archive from **RuleTrace**, extract it and run `./ruletrace --install-cli` there. Add `~/.local/bin` to your shell's `PATH`. On macOS, copy `RuleTrace.app` to `~/Applications/` to install the menu bar client.

On Debian 13 with KDE Plasma, extract the matching amd64 or arm64 package artifact from the tool's **RuleTrace Debian KDE desktop** workflow. From the directory containing the package, install both the CLI and the Qt desktop client with `sudo apt install ./ruletrace_*_"$(dpkg --print-architecture)".deb`.

## Choose a published snapshot

Select the **publication root** containing [stash.yaml](../stash.yaml) and [rules/](../rules/) from the same revision. This is the repository root by default. The local build directory `.local/build/` contains `stash-routing.yaml` and unsplit providers. The publisher creates `stash.yaml` and the numbered domain files in its output directory. Mixing the two layouts can leave provider references unresolved. See [upgrading a split configuration](upgrading.md) when the file list changes.

From the publication root, save the folder for the CLI and both desktop apps.

```sh
ruletrace --set-root .
ruletrace --details github.com
```

For a one-time query, use `ruletrace --root . --no-cache baidu.com`. On KDE, open **RuleTrace** from the application menu and click **Choose rules folder…**. On macOS, right-click the menu bar icon and choose **Choose Rules Folder…**.

The first static match can differ from a live Stash decision when process, DNS, ASN or GeoIP information is unavailable. Use `--details` to see other matches and skipped conditions. Within each classical provider, the generator removes duplicates and sorts rule strings lexicographically before adding source annotations. Rule options are retained.
