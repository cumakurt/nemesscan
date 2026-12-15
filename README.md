# nemesscan

[Türkçe](README.tr.md)

nemesscan looks for hosts that run Microsoft IIS together with ASP.NET Framework. For CVE-2026-142748 it only detects that stack. It does not send an exploit request, and it cannot tell whether the security update is installed.

A matching stack is counted as an `exposure_candidate`. That is not a confirmed finding. The `X-AspNet-Version` header shows the CLR family, not the patch level.

Scan only systems you are allowed to test.

## Developer

Cuma KURT <cumakurt@gmail.com>

- https://github.com/cumakurt/nemesscan
- https://www.linkedin.com/in/cuma-kurt-34414917/

## License

Copyright (C) 2026 Cuma KURT

nemesscan is free software under the GNU Affero General Public License, version 3 or any later version. The full text is in [LICENSE](LICENSE).

## Install

Go 1.22 or newer is required. `make install` compiles `./nemesscan` in this directory. It does not copy the binary anywhere else.

1. Install Go, then check the version:

```sh
go version
```

On Debian or Kali:

```sh
sudo apt install golang-go
```

2. Enter the project directory, the one that contains the `Makefile`:

```sh
cd /path/to/nemes
```

3. Build the binary in that directory:

```sh
make install
```

4. Check that the program starts:

```sh
./nemesscan --help
```

Run it from this directory as `./nemesscan`, or add the directory to `PATH`.

## Usage

```sh
./nemesscan --target 192.0.2.10
./nemesscan --target 192.0.2.0/24
./nemesscan -f targets.txt --port 80,443,8080
./nemesscan --target 192.0.2.10 --port 8080-8082 --json
./nemesscan --target 0.0.0.0/0
```

A target is an IP address, a CIDR prefix, or a file of those. A file has one target per line. Blank lines and lines starting with `#` are ignored. Hostnames are rejected.

IPv4 prefixes, including `0.0.0.0/0`, are walked instead of stored. There is no host-count limit. Every address in a prefix is scanned, including the network and broadcast addresses.

## Options

| Option | Meaning |
| --- | --- |
| `--target`, `-t` | IP address or CIDR prefix. Repeatable. |
| `--file`, `-f` | Target file. |
| `--port` | Ports or ranges. Default `80,443,8080`. Replaces that list. At most 128 ports. |
| `--connect-timeout` | TCP connect timeout. Default `2s` (100ms–30s). |
| `--timeout` | HTTP fingerprint timeout. Default `5s` (100ms–60s). |
| `--concurrency` | Workers for the connect pool and for the fingerprint pool. Default 256, maximum 512. |
| `--json` | Write the machine-readable report to stdout. |
| `--open-only` | Kept for compatibility. The text report already omits per-port lines. |

Ports 443 and 8443 try HTTPS first. Other ports try HTTP, then HTTPS. Redirects are not followed. Only `GET /` is sent. Connections are direct. TLS certificate checks are disabled because targets are raw IP addresses.

## Output

On a terminal, the summary and the progress stay on one line. The line is updated in place.

A finished scan lists only `confirmed` addresses. This scanner does not confirm the finding, so that list stays empty. IIS and exposure-candidate counts still appear on the line.

Ctrl+C stops the scan and keeps exposure candidates found so far.

- Up to 10 addresses stay on the line.
- More than 10 are written to `nemesscan-detected-*.txt`, and the line shows that path.

That file is not a list of confirmed findings. If more than 10 hosts were confirmed, that separate list is written to `nemesscan-affected-*.txt`.

`--json` includes every port record for a small scan. For a walked prefix it keeps the counts and the exposure candidates, not every closed port.

Color is used only on a terminal. Output stays plain when `NO_COLOR` is set or `TERM=dumb`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The scan finished, or help was requested. |
| 1 | A runtime or file error. |
| 2 | A bad command line. |
| 130 | The scan stopped on Ctrl+C or SIGTERM. |
