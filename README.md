# LocalMaxxing Runtime

LocalMaxxing Runtime opens `.lmxapp` documents on macOS and Windows. LocalMaxxing Studio creates them. The v1.0.1 installers include both applications. You can find them under [**Releases**](https://github.com/junaidinam/localmaxxing/releases/latest). The Windows x64 and ARM64 installers are unsigned developer builds. The Mac disk image is signed and notarized for Apple silicon.

## LocalMaxxing Studio

LocalMaxxing Studio turns a description into a small offline tool. Start with an idea, like a CSV dashboard or an expense tracker, and choose a project folder. Studio breaks the work into tasks, uses local AI workers to write the code, and shows you the changes, test results, and build logs as it goes.

Studio packages the finished tool as a `.lmxapp` file. Anyone with LocalMaxxing Runtime can open it and use it offline without installing Studio or an AI model.

<img width="1311" height="762" alt="Studio home screen with fields for a project name and an app idea" src="docs/screenshots/01-studio-home.png" />

[See all seven screenshots, from Studio home to the TaxMate calculator.](docs/screenshots/)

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
