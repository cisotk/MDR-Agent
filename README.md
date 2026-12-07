# CISOTK MDR agent

A small, read-only program for Linux servers. It reads the log files you choose
in **CISOTK › Infrastructure Security › MDR** and sends their new lines to
CISOTK over HTTPS. CISOTK checks them for anomalies (brute-force logins, web
attacks, new admin accounts, error spikes, your own keywords…) and shows what
it finds on the MDR page.

The whole agent is one Go file (`main.go`) with no dependencies, so you can read
every line of it before you install it.

## What it can and can't do

| It does | It never does |
|---|---|
| Reads the log files listed in CISOTK | Run commands or scripts, from CISOTK or anyone |
| Sends their new lines to the CISOTK API over HTTPS | Write, change or delete any of your files |
| Remembers how far it has read (`/var/lib/cisotk-mdr/state.json`) | Open a port or accept connections |
| Reports whether each file is readable | Read outside the folders allowed in its config, even if CISOTK asks |

Three locks keep it read-only, all on your side:

1. **Its own user.** It runs as `cisotk-mdr`, a system user with no login and no
   privileges. It can only read what that user can read.
2. **Allowed folders.** `allow` in `/etc/cisotk-mdr/agent.conf` (root-only)
   lists the only folders it may read, `/var/log` by default. A path outside
   them is refused, including through symlinks.
3. **A locked-down service.** systemd runs it with a read-only filesystem, no
   capabilities, no new privileges, and capped memory and CPU
   (`packaging/cisotk-mdr.service`).

## Install

Needs Linux with systemd, x86-64 or ARM64. Run as root:

```bash
git clone https://github.com/cisotk/MDR-Agent.git cisotk-mdr-agent && cd cisotk-mdr-agent
sudo ./install.sh --api https://api.ciso-toolkit.com
```

It asks for the agent token from the MDR page (it starts with `mdr_`). It
then installs the binary from `dist/` after checking its SHA-256, creates the
`cisotk-mdr` user, writes the config and starts the service.

Prefer to build it yourself? Install Go 1.21+ and add `--build`.

## Giving it read access

The agent can only read files the `cisotk-mdr` user can read.

- **Debian and Ubuntu:** most of `/var/log` belongs to the `adm` group. The
  installer adds `cisotk-mdr` to it (skip with `--no-adm-group`).
- **Any other file:** give the user read access to the file's folder, including
  files created later (so log rotation keeps working):

  ```bash
  sudo setfacl -m u:cisotk-mdr:rx /var/log/myapp
  sudo setfacl -d -m u:cisotk-mdr:r /var/log/myapp
  sudo setfacl -m u:cisotk-mdr:r /var/log/myapp/*.log
  ```

- **Outside `/var/log`:** also add the folder to `allow` in
  `/etc/cisotk-mdr/agent.conf`, then `sudo systemctl restart cisotk-mdr`.

Check what it can read at any time (sends nothing):

```bash
sudo runuser -u cisotk-mdr -- cisotk-mdr -check
```

## Day to day

```bash
systemctl status cisotk-mdr      # running?
journalctl -u cisotk-mdr -f      # what it's doing
sudo ./uninstall.sh              # remove it completely
```

The first time a file is added, the agent also sends its last 512 KB, so recent
history is checked too (`backfill_kb` in the config). After that, only new lines.
It follows log rotation and reports a file that was cleared.

## Build the release binaries

```bash
make test
make dist   # dist/cisotk-mdr-linux-amd64, dist/cisotk-mdr-linux-arm64, dist/SHA256SUMS
```
