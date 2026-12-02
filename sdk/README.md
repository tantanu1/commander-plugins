# Commander plugin SDK

Everything needed to build a Commander plugin. Guide: [docs/PLUGIN-DEV.md](../docs/PLUGIN-DEV.md).

| | |
|---|---|
| [include/commander_plugin.h](include/commander_plugin.h) | The plugin C ABI, version 1 (MIT), as of Commander v0.0.49: optional `public_url`, `dir_size` and `properties`, `CMDR_NEED_PASSPHRASE`, `host->flags`. Plugins built against an older copy keep working (size-prefixed structs, append-only). |
| [examples/hello-c](examples/hello-c) | Read-only `hello://` plugin in C, its `plugin.toml`, and `test_host.c`, a small host that loads a plugin and checks it. |
| [examples/hello-rust](examples/hello-rust) | Read-only `hellors://` plugin in Rust (no dependencies): `cargo build --release`. |
| [examples/hello-python](examples/hello-python) | Read-write in-memory `hello://` plugin in Python 3.9+ (standard library only) over the stdio JSON-RPC transport; needs Commander v0.0.19 or newer. Public domain (CC0). |

Build and test the C example:

```sh
cd examples/hello-c
cl /LD /O2 /I ..\..\include hello.c /Fe:hello.dll                 # Windows (MSVC)
cc -shared -fPIC -O2 -I ../../include hello.c -o libhello.so      # Linux
cc -dynamiclib -O2 -I ../../include hello.c -o libhello.dylib     # macOS

cl /I ..\..\include test_host.c && test_host hello.dll hello://   # Windows
cc -I ../../include test_host.c -ldl -o test_host && ./test_host ./libhello.so hello://   # Linux
```

Install: copy `plugin.toml` and the library into `<plugin folder>/hello/`
(Windows `%APPDATA%\commander\plugins`, Linux/macOS `~/.config/commander/plugins`), restart
Commander and type `hello://` in the path bar.
hello-c and hello-python both use the `hello://` scheme: install one of them at a time.

The Rust example installs the same way: `plugin.toml` plus `target/release/hello_rust.dll`
(`libhello_rust.so`, `libhello_rust.dylib`) into `<plugin folder>/hello-rust/`.

Ready-made plugins (S3, FTP/FTPS, SFTP, SMB, 7-Zip, VMware, WSL, Docker, System, Registry, ADB,
Video preview) with source: [tantanu1/commander-plugins](https://github.com/tantanu1/commander-plugins).
List your own plugin in Commander's Browse registry with a pull request to
[tantanu1/commander-plugin-registry](https://github.com/tantanu1/commander-plugin-registry)
(see [Versions and the registry](../docs/PLUGIN-DEV.md#versions-and-the-registry)).
