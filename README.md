# jailgap

Replay fail2ban's config load order offline and find jail settings that **silently do not apply**.

fail2ban almost never complains about a config that does not protect you. A jail you enabled in
`jail.local` can be switched back off by some `jail.d/*.local` file a config-management role dropped
years ago. `maxretries = 3` is accepted as a harmless variable while `maxretry` stays at 5.
`[ngnix-http-auth]` creates a new jail that doesn't exist instead of tuning the real one. A `[DEFAULT]
ignoreip` with one public `/8` in it quietly exempts sixteen million addresses from every jail.
`jailgap` reads the same files in the same order fail2ban does and tells you which line actually
wins, and where.

Offline, read-only, stdlib Python 3.8+, no dependencies.

## What is new here

`fail2ban-client -d` dumps the parsed config, but it needs fail2ban installed. It also runs on the
target host, doesn't say which file each value came from, and doesn't judge whether a value is safe.
Existing hardening checklists (Lynis, CIS benchmarks) only check that fail2ban is installed and
running. jailgap is a **precedence-aware static audit** of the config tree itself:

* It replays the documented load order (`jail.conf`, `jail.d/*.conf`, `jail.local`, `jail.d/*.local`,
  each group alphabetical) plus `[INCLUDES] before/after`, `[DEFAULT]` inheritance and
  `%(var)s` interpolation, and records the `file:line` of every effective value (`--explain JAIL`).
* It reports *overrides that weaken protection*: a later file that disables a jail, shortens
  `bantime`/`findtime`, raises `maxretry` or widens `ignoreip`.
* It catches the things fail2ban accepts without complaint, and the things that make a jail
  fail at startup, before you deploy.

You can run it in CI against the `/etc/fail2ban` tree in your Ansible/Salt/Puppet repo, or on a
copied tree from a host.

## Rules

| rule | severity | meaning |
|---|---|---|
| `disabled-by-later-file` | warn | a file later in load order sets `enabled = false` over your `true` |
| `override-weakens` | warn | a later file shortens bantime/findtime, raises maxretry, or widens ignoreip |
| `override` | info | a later file changes another security-relevant key |
| `typo-option` | warn | unknown key close to a real one (`maxretries`, `bantim`, `findtimes`) |
| `typo-jail` | warn | section only defined in override files, close to a real jail name |
| `default-enabled` | warn | `enabled = true` in `[DEFAULT]` turns on every jail |
| `filter-missing` | error | enabled jail's filter (explicit or defaulting to the jail name) has no `filter.d/*.conf` |
| `action-missing` | error | an action line names something with no `action.d/*.conf` |
| `logpath-unset` | error | file backend with no logpath |
| `logpath-missing` | error | with `--root`, no file matches the logpath glob (fail2ban refuses to start the jail) |
| `logpath-ignored` | warn | `backend = systemd` makes `logpath` dead |
| `bad-bool` / `bad-time` / `bad-maxretry` / `zero-findtime` | error | values fail2ban rejects or that make the jail inert |
| `increment-capped` | warn | `bantime.maxtime` below `bantime` with `bantime.increment` |
| `broad-ignoreip` | error/warn | `0.0.0.0/0`, public `/8`, private `/8`, public `/16`, unparseable entries |
| `dns-ignoreip` | info | hostname in ignoreip (the allow list depends on whoever controls that DNS record) |
| `duplicate-key` | warn | same key twice in one section of one file |
| `include-missing` | error | `[INCLUDES]` points at a missing file |
| `unresolved` | warn | `%(var)s` left undefined in filter/action/logpath |

Findings that come from one inherited line (say, a `[DEFAULT] ignoreip`) are merged into one
finding that lists every affected jail.

## Install

```bash
pip install git+https://github.com/rashedhasan090/jailgap
# or just run from a checkout, no install needed
python3 -m jailgap /etc/fail2ban
```

## Usage

```bash
jailgap [CONFDIR] [--root /] [--jail NAME] [--explain JAIL]
        [--format text|json|md] [--fail-on error|warn|info|never]
```

* `CONFDIR` defaults to `/etc/fail2ban`.
* `--root /` turns on log-file existence checks (use the root of a copied filesystem in CI).
* Exit code is 1 when a finding at or above `--fail-on` (default `error`) exists, 2 on usage errors.

## Demo

`examples/etc-fail2ban` is a small but realistic tree (stock-like `jail.conf`, a Debian
`defaults-debian.conf`, a `jail.local`, and two `jail.d/*.local` drop-ins). `examples/rootfs`
stands in for the host filesystem.

```bash
python3 -m jailgap examples/etc-fail2ban --root examples/rootfs --explain sshd
```

Excerpt (full output in `examples/expected-output.txt`):

```
jailgap 0.1.0: 6 file(s) in load order, 3 enabled jail(s): nginx-http-auth, ngnix-http-auth, wordpress
ERROR action-missing         jail.d/web.local:5  [nginx-http-auth] action 'sendmail-whois' has no action.d/sendmail-whois.conf; nothing gets banned
ERROR broad-ignoreip         jail.local:2  [nginx-http-auth, ngnix-http-auth, wordpress] 52.0.0.0/8 exempts 16,777,216 addresses from banning
ERROR filter-missing         jail.local:11  [ngnix-http-auth] filter 'ngnix-http-auth' (defaults to the jail name) has no filter.d/ngnix-http-auth.conf; the jail fails to start
WARN  disabled-by-later-file jail.d/zz-override.local:3  [sshd] enabled = 'false' overrides 'true' from jail.local:5 (later in fail2ban load order wins)
WARN  typo-option            jail.local:7  [sshd] unknown option 'maxretries' (did you mean 'maxretry'?); ...

effective settings for [sshd]
  enabled    = false   (jail.d/zz-override.local:3 [sshd])
  bantime    = 10m   (jail.d/zz-override.local:4 [sshd])
  ...
```

The admin thought SSH was protected with a one-day ban. In fact the sshd jail is off.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Limits

jailgap models fail2ban's documented INI semantics, not every corner of its parser. It doesn't
evaluate `failregex` against logs (`fail2ban-regex` does that), and it doesn't check that the
firewall backend exists on the host. Jail-level `filter.d/*.local` and `action.d/*.local` count
as present. Treat `info` findings as review prompts.

## License

MIT, copyright 2026 Rashed Hasan.
