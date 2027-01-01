# Changelog

Older versions are described on the [releases page](https://github.com/Revengesuzuki/rsSixOnly/releases) and in [PLAN.md](PLAN.md).

## 3.1.0

Only fixes. Most are for `--same-answers` and `--ask`.

- An address of the asker that the server shortens, such as `198.51.100.0/24`, `198.51.100.xxx` or `2001:db8:51:100::`, no longer counts as a difference. Neither does one written as a number, backwards or with dashes.
- An HTTP answer that pauses for more than a second is read to its end. It looked different when the server was slower over one protocol.
- An answer that ends in time over one protocol only is reported as that.
- Answers that come after another one, such as `103 Early Hints`, are compared, and not the first one.
- A port that never answers takes 20 seconds instead of 40.
- `--ask` no longer waits a minute for a port that is open on 127.0.0.1 or ::1 alone, and says so. It also says when the command never opened the port.
- If the server ends while it is asked, the report always names the protocol over which that happened.
- `--ask` leaves out what follows a `#`, as browsers do, and understands `HTTP://` and `http://localhost:8080?a=b`.
- After SIGKILL, rsSixOnly removes its folder in `/tmp` as well.
- Characters from U+0080 to U+009F, which control some terminals, and bytes that are no letter appear as `?` in the report.

## 3.0.0

New: servers that answer people with an IPv6 address differently. An allowlist that knows only IPv4 or an address cut at the first colon does not show as long as the server only has to have its port open.

- `--same-answers` starts a server on a network with both protocols, asks each TCP port that it opens over IPv4 and over IPv6, as another machine would, and compares the answers. Clocks, counters and the address of the asker do not count as a difference.
- `--ask URL` asks for a certain address, for example `http://localhost:8080/login`. It can be given several times.
- The report, the JSON file, the warnings and the summary page of a workflow know the new finding, "Answers differently over IPv6".

This is a separate question, so the run without IPv4 does not take place with the new options. Without them nothing changes, neither the runs nor the report. Servers that speak TLS cannot be asked.

## 2.0.0

New: networks where IPv6 is there, but its packets get lost. Some programs turn to IPv4 there after a fraction of a second, others wait for two minutes or never try it.

- `--broken-ipv6` runs the command normally and then on such a network. It names each TCP connection that turned to IPv4 only after 10 seconds or longer, or never. Shorter waits are in a note, with their length.
- The report, the JSON file, the warnings and the summary page of a workflow know the two new findings, "Never goes back to IPv4" and "Goes back to IPv4 late".

This is a separate question, so the run without IPv4 does not take place with the new option. Without it nothing changes, neither the runs nor the report.

## 1.0.0

New: networks with NAT64 and DNS64. Many IPv6-only networks, those of mobile operators among them, lead to IPv4 servers through a gateway. What fails on a network without any IPv4 can work there.

- `--nat64` runs the command once more on such a network and says for each finding whether it is a dependency there too. This is also in the JSON report, the warnings and the summary page of a workflow.
- `--nat64-only` checks for such a network alone. A server that has no IPv6 address is no finding then.
- The name server of that network makes up IPv6 addresses as RFC 6147 says, over UDP and TCP, and answers questions about `ipv4only.arpa`, from which programs learn the prefix of the gateway (RFC 7050). The gateway passes connections on to IPv4 servers, but not to private addresses.
- What only shows up on the network with NAT64, because the command gets further there, is reported as well.

Without the new options nothing changes, neither the runs nor the report.

## 0.4.11

An update is recommended for everybody, and most of all for those who use the action or run rsSixOnly with sudo.

Safety:

- On systems where sudo has no search path of its own (`secure_path`), the action could start a program from the search path of the workflow as root. It uses the programs of the system now. The standard machines of GitHub have `secure_path`. The README and the message about missing rights show the sudo command with whole paths, for the same reason.
- `--json` no longer overwrites a file that is not an older report. If the name of the file was forgotten, as in `--json ./build.sh`, the program took the script for the report and emptied it.
- With `sudo`, `--json` gives a report to the caller only if it made the file. The owner of a file that was there before stays the same.
- Names of programs and files cannot be taken for commands of a workflow any more when the report is printed.
- A command that asks for very many addresses, ports or names no longer uses up the memory of rsSixOnly. After 100,000 the report says that the rest was not checked.

Fixes:

- The report comes at once after a run with many thousand connections. Before, 16,000 names took 37 seconds.
- The summary page of a workflow stays below the size that GitHub accepts.
- The `options` of the action can be on several lines. Before, only the first line was read.
- A connection could be taken for established too early if its descriptor had the number of one that had just been closed. The relay then did not try the next address.
- Name servers count towards the limit of 1024 relayed addresses, so a scan of port 53 no longer runs without a limit.

## 0.4.10

- The run without IPv4 has only the name server with an IPv6 address, as an IPv6-only network does. Before, the second one could not be reached, and a program that gave up because of it was reported or got "could not check".
- A link-local name server in `/etc/resolv.conf`, such as `fe80::1%eth0`, is used. Before, no name could be looked up if there was no other.
- The next name server is also asked after an empty answer from one that does not look names up for others, and after a refusal over TCP.
- On a machine without IPv6 and with a slow name server, connections are passed on that failed before.
- `options no-aaaa` in `/etc/resolv.conf` no longer leads to a finding.
- It runs on machines started with `ipv6.disable_ipv6=1`.
- `--ignore` and `--connect-to` take names in upper case and with a dot at the end.
- A full `/tmp` is reported. Before, the command ran without name servers.
- All packets of one `sendmmsg` call are looked at, not only the first 64.

## 0.4.9

- If a name server of the machine is silent or refuses, the next one is asked, as the system itself does. Before, a command could fail only without IPv4 for that reason, and the answer was "could not check".
- A program that looks up the machine's own name over IPv4 only is reported as `own-ipv4-address-needed`, also on systems where that name does not lead to a 127 address.
- A program whose first thread has ended is reported by its name instead of its process number.

## 0.4.8

- Ctrl-C in the moment before the command starts is no longer lost. Between two runs it ends everything.
- A program whose first thread has ended is checked as well, on Linux 6.9 and newer. Before, the answer was "could not check".
- On old kernels, seen with Linux 5.6, a call on a socket that could not be inspected was left out without a word. Now the answer is "could not check".
- If the command fails and it looked for a service on this machine that is not there, a note names `--host-port`.
- "Could not check" says so when something that `--ignore` hides may be the reason.

## 0.4.7

- After every failure that nothing explains, the command now also runs with an IPv4 address that leads nowhere. Before, that happened only if a program asked for the machine's addresses in the usual way, so programs that use the older `ioctl` calls got "could not check".
- With `--no-loopback4` and `--ignore`, a failure that may come from the ignored address or port is no longer reported as "127.0.0.1 needed". The answer is "could not check".
- If an address belongs to several names, the finding lists the other names too.

## 0.4.6

- A server that gives up without IPv4 and ends with exit code 0 is reported.
- A program that needs an IPv4 address of this machine is reported as `own-ipv4-address-needed`.
- With `--no-loopback4`, UDP connections that only sort addresses are left out of the report.

## 0.4.5

- `--no-loopback4` reports connections to 127.0.0.1 and ports on it, as `loopback-ipv4-needed`.
- A TCP port that a program opens only when the machine has an IPv4 address is reported.
