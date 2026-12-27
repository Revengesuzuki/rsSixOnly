# Changelog

Older versions are described on the [releases page](https://github.com/Revengesuzuki/rsSixOnly/releases) and in [PLAN.md](PLAN.md).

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
