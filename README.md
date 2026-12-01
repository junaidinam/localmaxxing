# LocalMaxxing Runtime

LocalMaxxing Runtime opens `.lmxapp` documents on macOS and Windows. LocalMaxxing Studio creates them. The v1.0.1 installers include both applications. You can find them under [**Releases**](https://github.com/junaidinam/localmaxxing/releases/latest). The Windows x64 and ARM64 installers are unsigned developer builds. The Mac disk image is signed and notarized for Apple silicon.

## Source

| Folder | Contents |
| --- | --- |
| `runtime/` | macOS and Windows desktop hosts, Python Runtime core, and update schemas |
| `protocols/lmxapp/` | The document format, schemas, inspector, validator, and conformance tests |
| `protocols/lmxflow/` | The earlier declarative workflow format and validator |
| `shared/` | Python contracts for storage, paths, and application data |

Studio, Atlas, and the installer build scripts are maintained separately.

## Run the document format tests

From the repository root with Python 3.11 or later in a virtual environment, run

```sh
python -m pip install "./protocols/lmxapp[test]"
python -m pytest protocols/lmxapp/tests
```

The source in this repository is available under the [MIT license](LICENSE).
