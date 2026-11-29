# Airgapped install

ctprobe follows public Certificate Transparency logs and resolves names, so a machine without internet access has nothing to measure. What works offline is installing and building.

## Install from a copied release

On a connected machine, download `ctprobe-linux-<arch>.tar.gz` and its `.sha256` from the releases page and check it with `sha256sum -c`. On the target:

```sh
tar xzf ctprobe-linux-<arch>.tar.gz
sudo install -m 0755 ctprobe /usr/local/bin/ctprobe
```

Then set up the config and unit as `install.sh` would (see `README.md`), pointing the log list and resolver settings from `config.example.toml` at sources reachable from that network.

## Offline build

```sh
cargo vendor --locked vendor > .cargo-vendor.toml   # on a connected machine
# copy the tree, then on the target:
cargo build --release --offline --locked --config .cargo-vendor.toml
```

## TLS

ctprobe speaks plain HTTP. Put a reverse proxy in front with a certificate from a local CA or a self-signed one.
