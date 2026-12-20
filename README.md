# vanguards-rs

[![Crates.io](https://img.shields.io/crates/v/vanguards-rs)](https://crates.io/crates/vanguards-rs)
[![CI](https://img.shields.io/github/actions/workflow/status/tn3w/vanguards-rs/tests.yml)](https://github.com/tn3w/vanguards-rs/actions)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](https://github.com/tn3w/vanguards-rs/blob/master/LICENSE)

Protects Tor onion services against guard discovery and related traffic analysis attacks.
It runs next to C Tor and talks to it over the control port.

vanguards-rs is based on the Python addon
[vanguards](https://github.com/mikeperry-tor/vanguards). Its guard rotation follows
[Arti](https://gitlab.torproject.org/tpo/core/arti), Tor's Rust implementation.

> [!WARNING]
> Versions before 2.0.0 did not detect attacks on a real Tor
> ([#1](https://github.com/tn3w/vanguards-rs/issues/1)). Please upgrade.
> vanguards-rs has not had an independent security audit.

## Quick start

Requires Tor 0.4.7 or newer and Rust 1.88 or newer.

Enable the control port in your `torrc` and reload Tor:

```text
ControlPort 9051
CookieAuthentication 1
```

Then install and run vanguards-rs as a user that can read Tor's control cookie:

```bash
cargo install vanguards-rs
vanguards-rs --state /var/lib/tor/vanguards.state
```

Without connection options it tries `/run/tor/control` first, then `127.0.0.1:9051`.

## Components

| Component    | Default | What it does                                                           |
| ------------ | ------- | ---------------------------------------------------------------------- |
| `vanguards`  | on      | Pins the second and third hop of onion service circuits to few relays  |
| `bandguards` | on      | Closes circuits with dropped cells, excessive traffic or excessive age |
| `rendguard`  | on      | Closes circuits to rendezvous points that are used suspiciously often  |
| `logguard`   | on      | Logs Tor's warnings and recent messages when a circuit is closed       |
| `cbtverify`  | off     | Measures circuit build timeout rates                                   |
| `pathverify` | off     | Warns when circuits do not use the expected guards                     |

Turn components off with `--disable-<name>` and the optional ones on with
`--enable-<name>`.

### Guard rotation

| Layer | Guards | Lifetime      |
| ----- | ------ | ------------- |
| 2     | 4      | 1 to 12 days  |
| 3     | 8      | 1 to 48 hours |

These are Arti's defaults. Each lifetime is the larger of two random values, which favors
longer use. A guard is replaced as soon as it expires, leaves the consensus or matches
`ExcludeNodes`, including its countries. Guards are stored in the state file, so a restart
does not pick new ones.

## Configuration

vanguards-rs reads `vanguards.conf` from the working directory, or the file given with
`--config`. Command line options take precedence. Write a file with all defaults with:

```bash
vanguards-rs --generate_config vanguards.conf
```

The most common settings:

```toml
control_socket = "/run/tor/control"
state_file = "/var/lib/tor/vanguards.state"
loglevel = "notice"
close_circuits = true

[vanguards]
num_layer2_guards = 4
max_layer2_lifetime_hours = 288

[bandguards]
circ_max_megabytes = 0
circ_max_age_hours = 24

[rendguard]
close_circuits_on_overuse = true
```

A limit of `0` disables the check. Set `circ_max_megabytes` above the largest transfer your
service needs. Run `vanguards-rs --help` for all command line options.

With `--one-shot-vanguards`, vanguards-rs picks guards, saves them to your `torrc` and exits.
The other components do not run in this mode.

## Library

```rust,no_run
use vanguards_rs::{Config, Vanguards};

#[tokio::main]
async fn main() -> vanguards_rs::Result<()> {
    let config = Config {
        control_port: Some(9051),
        ..Config::default()
    };
    Vanguards::from_config(config).await?.run().await
}
```

See the [API documentation](https://vanguards.tn3w.dev/docs/).

## License

[Apache License 2.0](https://github.com/tn3w/vanguards-rs/blob/master/LICENSE)
