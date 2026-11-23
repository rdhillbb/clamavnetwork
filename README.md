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

## Add the network service to ClamAV: the process

This repository does not contain ClamAV. You install ClamAV from its official
source, then add this service in front of it. ClamAV is not changed.

![Adding the network service to ClamAV: six steps](docs/images/add-to-clamav.svg)

You need Go 1.25 or newer (the version named in `gateway/go.mod`) and a Linux
or macOS machine.

### Step 1. Install ClamAV

```sh
sudo apt install clamav-daemon clamav-freshclam   # Debian, Ubuntu
brew install clamav                               # macOS
```

For other systems see the official guide:
<https://docs.clamav.net/manual/Installing.html>

### Step 2. Get the virus signatures

```sh
sudo freshclam
```

Keep `freshclam` running as a service. `scangate` refuses to scan when the
signatures are more than 7 days old.

### Step 3. Start `clamd` with a local socket

Use your system's `clamd` service, or start from the example settings in
[gateway/config/clamd.conf.example](gateway/config/clamd.conf.example). Note
the path of the socket. On Debian and Ubuntu it is usually
`/var/run/clamav/clamd.ctl`.

### Step 4. Download and build `scangate`

```sh
git clone https://github.com/rdhillbb/clamavnetwork.git
cd clamavnetwork
CGO_ENABLED=0 go -C gateway build -o .runtime/scangate ./cmd/scangate
```

The program is written to `gateway/.runtime/scangate`. To build for a Linux
server from another machine:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go -C gateway build -o .runtime/scangate-linux ./cmd/scangate
```

### Step 5. Start `scangate`

```sh
TZ=UTC gateway/.runtime/scangate serve \
  --clamd-socket /var/run/clamav/clamd.ctl \
  --data-dir /var/lib/scangate \
  --http-addr 127.0.0.1:5125 \
  --grpc-addr 127.0.0.1:5126
```

Put in your own socket path, data folder and addresses. The user that runs
`scangate` must be allowed to use the `clamd` socket and to write to the data
folder.

### Step 6. Check it and scan a file

```sh
curl -sS http://127.0.0.1:5125/v1/health
```

```json
{"status":"ok","signatures_updated":"2026-11-22T06:27:13Z"}
```

```sh
curl -sS -X POST http://127.0.0.1:5125/v1/scan \
  -H "Content-Type: application/octet-stream" \
  -H "X-Filename: sample.txt" \
  -H "X-Tenant: tenant-alpha" \
  --data-binary @sample.txt
```

```json
{"result":"clean","scan_id":"scan-7420a60a1f3fffe01876e997f8fc597f","sha256":"afe827e31b44ca8216ef2662bc084329d562a97cc75253c7fa49384e233ab263"}
```

A file that matches a virus signature comes back like this:

```json
{"result":"infected","reason":"malware","detail":"malware signature matched","threat":"Eicar-Test-Signature","scan_id":"scan-82d2ffe016a77c7700689253a93291a5"}
```

### On a server

The steps above run the service on one machine for a first try. For a server
(a service user, start at boot, an API key, hardening of `clamd`) follow
[gateway/docs/build-install-setup-instructions.md](gateway/docs/build-install-setup-instructions.md).

### When ClamAV is updated

ClamAV updates come from the official ClamAV source, not from this
repository. After a ClamAV update, run the checks in
[gateway/ops/patching/PATCH-RUNBOOK.md](gateway/ops/patching/PATCH-RUNBOOK.md).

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
