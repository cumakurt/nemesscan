# nemesscan

[Türkçe](README.tr.md)

nemesscan looks for Microsoft IIS and for ASP.NET Framework on IIS. It sends only `GET /`. It does not send an exploit request.

`CVE-2026-142748` is counted when IIS and ASP.NET Framework markers are both present. `CVE-2026-105519` is counted when Microsoft IIS itself is identified. Both counts are exposure candidates, not confirmed findings. Headers do not show whether the 2026-12-08 .NET Framework update or the 2026-12-10 Windows update is installed. `X-AspNet-Version` is the CLR family, not a patch level.

Scan only systems you are allowed to test.

## Findings

| CVE | Counted when | Update the headers cannot show |
| --- | --- | --- |
| CVE-2026-142748 | Microsoft IIS and ASP.NET Framework are both present | .NET Framework security update from 2026-12-08 |
| CVE-2026-105519 | Microsoft IIS is identified, with or without ASP.NET Framework | Windows security update from 2026-12-10 |

`Microsoft-HTTPAPI` and ASP.NET Core without IIS are not counted. A count is an exposure candidate. The scanner does not mark a host confirmed. `--assume-confirmed` is a test-only switch that counts exposure candidates as confirmed; it does not prove that an update is missing.

## Closing a finding

An exposure candidate means the product was seen. It does not prove the security update is missing. `confirmed` stays 0 because this scanner does not send an exploit request; only `--assume-confirmed` fills that count, and it marks the result as assumed. To be sure, check the update record on that server. The detection file is the list of servers to check.

Install both updates. One does not replace the other.

1. For CVE-2026-142748, install the .NET Framework security update from 2026-12-08 on each server that hosts ASP.NET Framework. The package depends on the Windows version. Look it up in the [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2026-142748).
2. For CVE-2026-105519, install the Windows security update from 2026-12-10 on every identified IIS server. That Windows update does not include the .NET Framework update. The package for each Windows version is in the [Security Update Guide entry for CVE-2026-105519](https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2026-105519).
3. Restart the server after the updates are installed. Restarting IIS or recycling an application pool does not finish the update. If both updates are installed first, one restart covers both.
4. On that server, confirm the packages are installed and the restart completed. Use Windows Update history, Microsoft's guidance for listing installed .NET Framework updates, or Microsoft Defender Vulnerability Management. `X-AspNet-Version` and the `Server` header are not patch levels.

Start with internet-facing IIS servers and servers that host sensitive applications. Microsoft's deployment notes are in the [customer guidance for CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519) and the [Defender guidance for both CVEs](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/).

A server is closed for these two CVEs when both applicable updates are installed and the restart has completed. If either update is missing, or the server has not restarted since the install, treat it as still exposed.

If a classic ASP.NET server may already have been compromised, the update does not remove access gained with a stolen machine key. Follow Microsoft's guidance for replacing those keys.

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
```

A target is an IP address, a CIDR prefix, or a file of those. A file has one target per line. Blank lines and lines starting with `#` are ignored. Hostnames are rejected.

IPv4 prefixes are walked instead of stored. Every address in a prefix is scanned, including the network and broadcast addresses. `0.0.0.0/0` is rejected because it is the entire IPv4 address space.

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
| `--assume-confirmed` | Count every exposure candidate as confirmed. Test and lab runs only; headers do not prove the update is missing. |

Ports 443 and 8443 try HTTPS first. Other ports try HTTP, then HTTPS. Redirects are not followed. Only `GET /` is sent. Connections are direct. TLS certificate checks are disabled because targets are raw IP addresses.

## Output

On a terminal, the summary and the progress stay on one line. The line is updated in place.

A finished scan lists only `confirmed` addresses on the line. This scanner does not confirm either finding, so that list stays empty unless `--assume-confirmed` is set. With that switch every exposure candidate is listed as `confirmed (assumed)`; the marker keeps the result distinguishable from a real confirmation. The line shows separate counts for `CVE-2026-142748` and `CVE-2026-105519`.

When an exposure candidate is found, its IP, port, CVE ids, and response details are written to `nemesscan-detected-YYYYMMDD-HHMMSS-<pid>.txt`. The absolute path is printed on the next line, under the status line. The file name carries the local timestamp, and the file header repeats it. Those rows are not confirmed findings. With `--assume-confirmed` they are marked `confirmed (assumed)`, and the header says the confirmation is an assumption from that switch.

Ctrl+C stops the scan and keeps exposure candidates found so far. Each kept address is labeled `exposure_candidate` and the CVE ids that matched, for example `CVE-2026-142748,CVE-2026-105519`.

- Up to 10 addresses stay on the line.
- More than 10 are written to `nemesscan-detected-*.txt`, and the path is printed on the next line.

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
