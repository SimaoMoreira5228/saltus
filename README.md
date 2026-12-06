# saltus

Send files from one device to another, over whatever route works: a short code you read out loud, a paired device,
or a phone on the same network.

It speaks the Magic Wormhole protocol, so the other side can run plain `wormhole`. When both sides run saltus it can
go over [iroh](https://github.com/n0-computer/iroh) instead, and phones are reached through
[LocalSend](https://localsend.org). Still early, expect things to change.

```sh
saltus send photo.jpg                   # shows a code, also lists nearby devices
saltus receive 7-guitarist-revenge

saltus pair                             # once, on both devices
saltus send ./album --to laptop         # no code after that
saltus contacts allow laptop 2GiB       # take its files without asking
saltus inbox

saltus send big.iso --ticket            # a long string instead of a code, no server
tar c . | saltus send -
saltus doctor                           # what works from this machine
```

Run `saltus` with no arguments for the rest.

## Building

You need Zig 0.17.1, CMake and Ninja (for bale), plus Rust for iroh.

```sh
zig build -Doptimize=fast               # binary in zig-out/bin
zig build -Doptimize=fast -Diroh=false  # no Rust needed, no iroh
```

Cross-compiling with iroh also needs `cargo-zigbuild` and the Rust target.

## Testing

```sh
zig build test
python tests/interop.py                 # needs magic-wormhole and its two servers
python tests/localsend.py
```

## License

Apache-2.0.
