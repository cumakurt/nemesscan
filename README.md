# nemesscan

[Türkçe](README.tr.md)

nemesscan looks for Microsoft IIS and for ASP.NET Framework on IIS. By default it sends only `GET /` and no exploit request.

`--poc enable` adds an opt-in check for `CVE-2026-142748`. On an endpoint that looks like IIS with ASP.NET Framework it sends the request chain for that CVE, runs `whoami` on the target, and reads the account name back. A host is listed as `affected` only when a complete account name returns. Add `--cmd "<command>"` to run another command instead and print its output per host. Nothing is sent unless `--poc enable` is on. This is an exploit request: use it only on systems you own or are written-authorized to test.

`CVE-2026-142748` is counted when IIS and ASP.NET Framework markers are both present. `CVE-2026-105519` is counted when Microsoft IIS itself is identified. Both counts are exposure candidates, not confirmed findings. Headers do not show whether the 2026-12-08 .NET Framework update or the 2026-12-10 Windows update is installed. `X-AspNet-Version` is the CLR family, not a patch level.

Scan only systems you are allowed to test.

## Findings

| CVE | Counted when | Update the headers cannot show |
| --- | --- | --- |
| CVE-2026-142748 | Microsoft IIS and ASP.NET Framework are both present | .NET Framework security update from 2026-12-08 |
| CVE-2026-105519 | Microsoft IIS is identified, with or without ASP.NET Framework | Windows security update from 2026-12-10 |

`Microsoft-HTTPAPI` and ASP.NET Core without IIS are not counted. A count is an exposure candidate. The scanner does not mark a host confirmed. `--assume-confirmed` is a test-only switch that counts exposure candidates as confirmed; it does not prove that an update is missing. `affected` is separate: it is filled only by a completed `--poc enable` check.

## Closing a finding

An exposure candidate means the product was seen. It does not prove the security update is missing. Header evidence never fills `confirmed` or `affected`: `confirmed` is only filled by `--assume-confirmed`, and `affected` only by a completed `--poc enable` check. To be sure, check the update record on that server. The detection file is the list of servers to check; an `affected` row tells you the code execution was proven there, not which update is missing.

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

The distribution package must be Go 1.22 or newer. When it is older, install the official toolchain from [go.dev/dl](https://go.dev/dl/) instead.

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
./nemesscan --target 192.0.2.10 --poc enable
./nemesscan --target 192.0.2.10 --poc enable --cmd "whoami /all"
```

A target is an IP address, a CIDR prefix, or a file of those. A file has one target per line. Blank lines and lines starting with `#` are ignored. Hostnames are rejected.

IPv4 prefixes are walked instead of stored. Every address in a prefix is scanned, including the network and broadcast addresses. `0.0.0.0/0` is rejected because it is the entire IPv4 address space. An IPv6 prefix is expanded in memory and is limited to 65536 addresses.

## Options

| Option | Meaning |
| --- | --- |
| `--target`, `-t` | IP address or CIDR prefix. Repeatable. |
| `--file`, `-f` | Target file. |
| `--port` | Ports or ranges. Default `80,443,8080`. Replaces that list. At most 128 ports. |
| `--connect-timeout` | TCP connect timeout. Default `2s` (100ms–30s). |
| `--timeout` | HTTP request timeout for the fingerprint and the PoC requests. Default `5s` (100ms–60s). |
| `--concurrency` | Workers for the connect pool and for the fingerprint pool. Default 256, maximum 512. |
| `--json` | Write the machine-readable report to stdout. |
| `--open-only` | Kept for compatibility. The text report already omits per-port lines. |
| `--assume-confirmed` | Count every exposure candidate as confirmed. Test and lab runs only; headers do not prove the update is missing. |
| `--poc` | `--poc enable` runs the check and fills `affected`. Any other value is a usage error. Off by default. |
| `--cmd` | Command to run instead of `whoami`. Requires `--poc enable`. Its stdout and stderr are printed per host. |
| `--winsxs` | WinSxS landing directory name or page path, repeatable. Replaces the embedded list. |
| `--winsxs-file` | Read landing candidates from a file instead of the embedded list. |
| `--base-path` | Application virtual directory, for example `/owa/auth`. Default `/`. |
| `--dots` | Number of `...` traversal segments. Default 8; raise it for a deep webroot. |
| `--max-segment` | http.sys `UrlSegmentMaxLength`. Default 260; raise it only if the target changed that registry value. |
| `--read-retries` | Read-back attempts per landing page. Default 3 (1–10). |

Ports 443 and 8443 try HTTPS first. Other ports try HTTP, then HTTPS. Redirects are not followed. By default only `GET /` is sent; `--poc enable` adds the two verification requests described below. Connections are direct. TLS certificate checks are disabled because targets are raw IP addresses.

### PoC check and command execution

`--poc enable` is off by default and only runs on endpoints the fingerprint identified as Microsoft IIS with ASP.NET Framework. An IIS-only endpoint, ASP.NET Core, and a host that did not answer over HTTP are skipped, and their JSON record has no `poc` value.

One run is two requests: the first starts `cmd` on the target, the second reads the output back. Without `--cmd` the command is `whoami`. With `--cmd` it is whatever you passed. Nothing is executed on the machine that runs the scan. Both requests use `--timeout` as their per-request timeout.

Without `--cmd`, a host counts as `affected` only when the read-back ends with the marker the command appends and the text before it is a single Windows account name. A truncated temp file, an error page, a reflected payload, or an access-denied message is rejected. With `--cmd`, a host counts as `affected` when the read-back completes, because the command ran to the end.

The failure reason is written to the detection file as `poc: failed (<reason>)`.

`--cmd` prints one block per host, so the result is readable even on a terminal:

```text
== 192.0.2.10:80  cmd: whoami /all
nt authority\system
--- stderr ---
```

#### .NET version coverage

The chain needs an existing ASP.NET page that compiles as VB, and the only reliable one is a DCS-compressed `aspnet_webadmin\default.aspx` inside `C:\Windows\WinSxS`. Its directory name ends in a content hash that cannot be derived offline, and every .NET Framework build has its own. The scanner therefore walks a candidate list and stops at the first page that compiles.

The embedded list has 51 entries covering .NET Framework 2.0 through 4.8.1 on Windows 7 through Windows 11 and Windows Server 2008 R2 through 2025, including ARM64. In-box builds come first, offline-installer builds last, so a common target stops early. You normally do not need to touch it. Three cases need a change:

- **The build is not in the list.** Get the name from the target with `dir C:\Windows\WinSxS\*aspnet_webadmin* /b` and pass it with `--winsxs`, or put it in a file and pass `--winsxs-file`.
- **The webroot is nested deeply.** Raise `--dots`; each `...` climbs one directory level.
- **`UrlSegmentMaxLength` was raised on the target.** Raise `--max-segment` to match.

A directory that exists is not automatically usable: an uncompressed C# page fails to compile as VB and produces a 500. A usable page starts with `DCS\x01`; `--winsxs-file` entries are tried in order, so put the confirmed ones first.

If every candidate returns 404, the traversal did not land: check that the webroot is on the `C:` drive, and that the .NET Framework build matches a listed entry. A 400 at every candidate usually means `targetFramework >= 4.6.2`, where `...` is no longer treated as `..`, and the vulnerability does not apply.

On a walked prefix every matching endpoint receives the check, so a large range means many exploit requests. Point `--target` at specific hosts when you only need to confirm a few.

A failed check does not change the exit code; a finished scan still exits 0.

## Output

On a terminal, the summary and the progress stay on one line. The line is updated in place.

A finished scan lists only `confirmed` addresses on the line. This scanner does not confirm either finding from headers, so that list stays empty unless `--assume-confirmed` is set. With that switch every exposure candidate is listed as `confirmed (assumed)`.

The `affected` field and list exist only with `--poc enable`. Without it, neither the line nor the JSON report contains an `affected` value. With it, a host appears as `192.0.2.10:80 affected whoami=<account>` only when the verification returned a complete account name; a failed check stays out of `affected`. Verified hosts are listed before any `confirmed` entry, and `--assume-confirmed` does not change them:

```text
nemesscan  ... confirmed 1  affected 1  192.0.2.10:80 affected whoami=nt authority\system  192.0.2.10:80 confirmed (assumed)
```

The line shows separate counts for `CVE-2026-142748` and `CVE-2026-105519`.

When an exposure candidate is found, its IP, port, CVE ids, and response details are written to `nemesscan-detected-YYYYMMDD-HHMMSS-<pid>.txt`. The absolute path is printed on the next line, under the status line. The file name carries the local timestamp, and the file header repeats it. Those rows are not confirmed findings. With `--assume-confirmed` they are marked `confirmed (assumed)`, and the header says the confirmation is an assumption from that switch. With `--poc enable` a row also carries `poc: verified whoami=<account>` or the failure reason.

Ctrl+C stops the scan and keeps exposure candidates found so far. Each kept address is labeled `exposure_candidate` and the CVE ids that matched, for example `CVE-2026-142748,CVE-2026-105519`.

- Up to 10 addresses stay on the line.
- More than 10 are written to `nemesscan-detected-*.txt`, and the path is printed on the next line.

That file is not a list of confirmed findings. With `--poc enable`, if more than 10 hosts were verified, that list is written to `nemesscan-affected-*.txt` with the account name for each host. That file is written only for a finished scan; a scan stopped with Ctrl+C keeps the detection list instead.

`--json` includes every port record for a small scan. For a walked prefix it keeps the counts and the exposure candidates, not every closed port.

With `--poc enable` the JSON report adds `poc` and `exploit_probe` at the top level, `poc_command` when `--cmd` was used, `counts.affected` when at least one host was affected, and per record `poc` with the value `verified`, `executed`, or `failed`. An affected record also carries `affected: true`, `poc_command`, and `poc_output` with the stdout; `poc_stderr` appears when the command wrote to stderr. `affected` is omitted, not empty, when nothing was affected. `exploit_probe` is true when at least one check request left the scanner.

Color is used only on a terminal. Output stays plain when `NO_COLOR` is set or `TERM=dumb`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The scan finished, or help was requested. |
| 1 | A runtime or file error. |
| 2 | A bad command line. |
| 130 | The scan stopped on Ctrl+C or SIGTERM. |
