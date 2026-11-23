# ClamAV Network Service (`scangate`)

Access ClamAV over gRPC and REST.

`scangate` is a small Go service that sits in front of an unmodified ClamAV
daemon (`clamd`). An application sends a file to it over the network and gets
a verdict back.

ClamAV itself is not part of this repository and is not changed. You install
or build ClamAV separately and point `scangate` at its socket.

## What this project adds to ClamAV

Plain ClamAV has no REST interface and no gRPC interface. An application
runs the ClamAV command line tools, links the ClamAV library, or speaks the
`clamd` socket protocol. This project puts a service in front of `clamd` so
that any application can ask for a scan with a normal network call.

![Plain ClamAV compared with the ClamAV Network Service](docs/images/before-and-after.svg)

| Topic | Plain ClamAV | With this service |
|---|---|---|
| How an application asks for a scan | ClamAV command line tools, the library, or the `clamd` socket protocol | gRPC, REST, a command line tool, or a web console |
| Who may call | Whoever can reach the socket | On the local machine: anyone, unless you set an API key. Beyond the local machine: an API key is required, and the service refuses to start without one |
| File type | Not checked against the file name | 14 allowed formats, detected from the content. A document whose content does not fit its extension is refused |
| Risky content inside documents | Depends on signatures and the `clamd` alert settings | Active content in PDF and Office files, scripts in SVG and unsafe XML entities are blocked by rule. HTML, Markdown and text come back with safe download headers |
| Old virus signatures | Scans continue unless `clamd` is configured otherwise | Uploads are refused when signatures are more than 7 days old |
| The uploaded file | Stays where the caller put it | The service (`scangate serve`) keeps no copy by default |
| Record of each scan | The `clamd` log | An audit record per scan (SQLite and a JSON lines log). If the record cannot be written, the verdict is `ERROR` |
| ClamAV code | | Unchanged. The service talks to `clamd` over its socket |

Optional parts, off by default in the service: a second scanning engine beside ClamAV, an
encrypted quarantine, storage of clean files with a repeat scan after new
signatures arrive, and a queue for an offline sandbox. They are described in
[gateway/README.md](gateway/README.md).

## The path of a file

![The path of a file: five steps from arrival to verdict](docs/images/scan-pipeline.svg)

A file that fails a step gets its verdict at that step and does not go on.
The verdicts are `CLEAN`, `BLOCKED`, `INFECTED`, `SUSPECT` and `ERROR`.

The allowed formats are PDF, DOCX, XLSX, PPTX, DOC, XLS, PPT, HTML, Markdown,
TXT, XML, SVG, JPEG and PNG, up to 100 MiB per file.

## The four ways in

| Way in | Address in the examples | Use it for |
|---|---|---|
| REST | `127.0.0.1:5125` | Upload a file with one HTTP call, for example `POST /v1/scan` |
| gRPC | `127.0.0.1:5126` | Streamed uploads from a service (`scangate.v1.ScanGateway`). Messages use a JSON codec; see the API guide |
| Command line | | `scangate scan <path>` and `scangate status`. It runs the same checks directly, without the server |
| Web console | `http://127.0.0.1:5125/` | Drag a file in and read the verdict |

The service has no built-in port numbers. You give the two addresses when you
start it; the guides use 5125 and 5126.

## What is in this repository

| Folder | Content |
|---|---|
| `gateway/` | The service: source code, tests, configuration examples and operations guides |
| `testapps/` | A test suite that drives the service over gRPC, REST, the command line and the web console |
| `reports/` | Guides as single HTML pages that open in any browser |

## Where to start

| You want to | Read |
|---|---|
| Understand what it does | [gateway/README.md](gateway/README.md) |
| Build and install it | [gateway/docs/build-install-setup-instructions.md](gateway/docs/build-install-setup-instructions.md) |
| Call the APIs | [gateway/docs/API-AND-INTERFACE-GUIDE.md](gateway/docs/API-AND-INTERFACE-GUIDE.md) |
| Use the command line and the APIs as an end user | [gateway/docs/END-USER-API-CLI-GUIDE.md](gateway/docs/END-USER-API-CLI-GUIDE.md) |
| Run the test suite | [testapps/USER-GUIDE.md](testapps/USER-GUIDE.md) |

## Requirements

- Go 1.25 or newer (the version named in `gateway/go.mod`)
- A running ClamAV daemon (`clamd`) to scan real files

## Build

From the root of this repository:

```sh
CGO_ENABLED=0 go -C gateway build -o .runtime/scangate ./cmd/scangate
```

The program is written to `gateway/.runtime/scangate`. For a Linux server:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go -C gateway build -o .runtime/scangate-linux ./cmd/scangate
```

How you place the program on a server and start it is up to you. The build
and install guide shows one way.

## Run the tests

The tests of the service run on Linux or macOS with Go, Bash and Python 3.
They do not need ClamAV, because they use a stand-in for the daemon:

```sh
go -C gateway test ./...
```

The end-to-end suite in `testapps/` starts a real ClamAV daemon. Today it
expects a local ClamAV installation at a fixed path and a local helper that
hands out TCP ports. It does not yet run on another machine without changes.
See [testapps/USER-GUIDE.md](testapps/USER-GUIDE.md) for what it expects.

## License

This project is licensed under the Apache License, Version 2.0. See
[LICENSE](LICENSE).

ClamAV is a separate program with its own license and is not included here.
This project is independent and is not affiliated with or endorsed by the
ClamAV project or its owner.
