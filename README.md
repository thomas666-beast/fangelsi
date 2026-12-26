# Fangelsi

**FreeBSD-style jails for Linux, built on Alpine, in one small Rust binary.**

Fangelsi (Icelandic for "prison") gives you lightweight, isolated Alpine Linux environments that behave like FreeBSD jails: each one has its own root filesystem, its own IP address, its own firewall rules, resource limits, and a service that starts and stops with it. You describe a jail in a small text file, run one command, and your Go, Python, Rust, Node or plain-shell service runs inside it, separated from the host and from the other jails.

It is a single static binary written in Rust with **no third-party crates**: only the standard library and a handful of libc functions. There is nothing to download at build time, no daemon you must keep running (except an optional supervisor), and no container runtime.

> **Status.** Fangelsi is a young, hand-written tool. The parts that have been exercised on a real machine (Parrot Linux) are listed in [Status and testing](#status-and-testing). Read [Security model](#security-model-and-honest-limits) before putting anything sensitive in a jail.

---

## Table of contents

1. [What you get](#what-you-get)
2. [Concepts for beginners](#concepts-for-beginners)
3. [Requirements](#requirements)
4. [Installation](#installation)
5. [Quick start: your first jail in five minutes](#quick-start-your-first-jail-in-five-minutes)
6. [A guided tour](#a-guided-tour)
7. [Command reference](#command-reference)
8. [Configuration reference](#configuration-reference)
9. [Templates](#templates)
10. [Networking in depth](#networking-in-depth)
11. [Storage: volumes, tmpfs, read-only root](#storage-volumes-tmpfs-read-only-root)
12. [Users and privileges inside a jail](#users-and-privileges-inside-a-jail)
13. [Resource limits](#resource-limits)
14. [Seccomp syscall filtering](#seccomp-syscall-filtering)
15. [Restart policy, health checks and the supervisor](#restart-policy-health-checks-and-the-supervisor)
16. [Recipes and cookbook](#recipes-and-cookbook)
17. [How it works internally](#how-it-works-internally)
18. [Security model and honest limits](#security-model-and-honest-limits)
19. [Troubleshooting](#troubleshooting)
20. [FAQ](#faq)
21. [Status and testing](#status-and-testing)
22. [Roadmap](#roadmap)
23. [Glossary](#glossary)

---

## What you get

| Area | What Fangelsi does |
|---|---|
| Filesystem | Each jail gets its own Alpine Linux root filesystem (the official `minirootfs`), unpacked once and reused. |
| Isolation | Separate user, PID, mount, UTS (hostname), IPC and network namespaces. Jail "root" is an unprivileged user on the host. |
| Privileges | Dangerous capabilities are dropped, `/dev` is a minimal private one, and services run as a non-root user by default. |
| Resources | Memory, process-count and CPU limits through cgroup v2. |
| Network | A private bridge, one IP per jail, NAT to the internet, and a default-deny firewall. |
| Jail-to-jail traffic | Blocked by default. You allow it explicitly, one direction at a time, by name. |
| LAN access | Blocked by default. You opt in per jail. |
| Port publishing | Forward a host port to a jail port. |
| Storage | Persistent named volumes that survive rebuilds and deletion, plus RAM-backed tmpfs mounts. |
| Hardening options | Read-only root filesystem and an opt-in seccomp syscall filter. |
| Templates | A small INI-style file describes a jail and how to build it (packages, commands, files to copy). |
| Lifecycle | create, start, stop, restart, clone, rebuild, destroy, plus a supervisor that restarts crashed services and runs health checks. |
| Boot | One command installs a systemd (or OpenRC) service that starts your autostart jails. |

### Design goals

- **No dependencies.** `cargo build --release` needs nothing from the network, the result is one binary you can copy to a server, and the code is small enough to read in an afternoon.
- **Secure by default, open by choice.** Everything restrictive is on by default or one setting away, and almost every restriction can be loosened for a specific jail. The goal is "let the user do what they want inside the jail", not to guess what they should be allowed to do.
- **Explicit over magic.** State lives in plain files under `/var/fangelsi`. There is no database and no hidden daemon state.

---

## Concepts for beginners

If you already know what a container or a namespace is, skip to [Requirements](#requirements).

### What is a jail?

A jail is a way to run programs in a box. Inside the box, programs see their own filesystem, their own network address, their own list of processes and their own hostname. Outside, on your real computer (the **host**), the box is just a handful of ordinary processes.

FreeBSD has had jails for over twenty years. Linux has the building blocks (namespaces, cgroups, capabilities, seccomp) but no single "jail" command, so tools such as Docker, Podman and LXC assemble them. Fangelsi assembles them too, with a smaller, more readable design that feels like a FreeBSD jail: one directory per jail, one config file per jail, a name and an IP.

### Is it a virtual machine?

No. A virtual machine runs its own kernel. A jail shares the host's kernel and is separated by kernel features. That makes jails fast to start and cheap in memory, but it also means the isolation is only as strong as the Linux kernel. See [Security model](#security-model-and-honest-limits).

### Why Alpine?

Alpine Linux is tiny (a few MB), uses the `musl` C library and `apk` package manager, and has a huge package repository. A fresh Fangelsi jail is about 8 MB. Programs built for glibc distributions (some prebuilt binaries) may not run on Alpine; see [FAQ](#faq).

### The pieces, in plain words

| Word | Meaning |
|---|---|
| **Namespace** | A private view of some part of the system. A PID namespace gives the jail its own process list (its first process is PID 1). A network namespace gives it its own network interfaces. |
| **User namespace** | Makes "root" inside the jail map to an ordinary, powerless user on the host (UID 100000). Even if someone becomes root in the jail, the host sees an unprivileged user. |
| **cgroup** | A kernel feature that limits how much memory, CPU and how many processes a group of processes can use. |
| **Capability** | A slice of root's power (for example "load kernel modules"). Fangelsi removes the dangerous ones. |
| **Seccomp** | A filter that blocks specific system calls. Optional in Fangelsi. |
| **Bridge** | A virtual network switch on the host. Every jail is plugged into it. |
| **NAT** | Lets jails use the host's internet connection by sharing its address. |
| **Template** | A text file describing how to build a jail. |
| **Volume** | A folder on the host that is mounted into a jail and keeps its data when the jail is rebuilt or deleted. |

---

## Requirements

### Host

- **Linux** with:
  - **cgroup v2** (the unified hierarchy; check that `/sys/fs/cgroup/cgroup.controllers` exists). Most current distributions use it by default.
  - **User namespaces** enabled for root (the default on mainstream kernels).
  - The `br_netfilter` kernel module (loaded automatically if available).
  - iptables-compatible netfilter (`iptables` and `iptables-restore`; the nft backend works).
- **Root access.** Fangelsi must run as root (`sudo ./fangelsi ...`). It creates network devices, firewall rules and namespaces.
- **x86_64 or aarch64** for Alpine. The optional seccomp filter supports x86_64 and aarch64 only.

### Commands Fangelsi calls

| Command | Package (Debian-family name) | Used for |
|---|---|---|
| `ip` | `iproute2` | bridge, veth pairs, network namespaces |
| `iptables`, `iptables-restore` | `iptables` | firewall and NAT |
| `unshare` | `util-linux` **2.38 or newer** | creating the namespaces with UID mapping (`--map-users`) |
| `nsenter` | `util-linux` | `exec`, `console`, build steps, health checks |
| `setpriv` | `util-linux` | dropping capabilities, loading the seccomp filter |
| `tar`, `cp`, `chown`, `du`, `install`, `timeout`, `pgrep` | `tar`, `coreutils`, `procps` | misc |
| `curl` or `wget` | `curl` | downloading the Alpine base image |

For the optional seccomp feature, `setpriv` must support `--seccomp-filter`. Newer util-linux releases document the option as loading a raw BPF filter from a file.

Run the built-in check:

```sh
sudo ./fangelsi doctor
```

It prints `ok` or `MISSING` for each requirement and exits non-zero if something essential is missing.

### Building (only on the machine that compiles it)

- **Rust 1.73 or newer** (`rustc` and `cargo`, for example from [rustup](https://rustup.rs)).
- No crates are downloaded: `Cargo.toml` has an empty `[dependencies]` section.

The finished binary needs no Rust toolchain on the machine where it runs.

---

## Installation

### Build it

```sh
cd fangelsi-rs
cargo build --release
cp target/release/fangelsi ./fangelsi      # optional: the examples below use ./fangelsi
sudo ./fangelsi doctor
```

To run the unit tests (config parsing, validation, SHA-256, seccomp filter generation): `cargo test`.

For a fully static binary that runs on any Linux of the same CPU architecture:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

### Install system-wide

```sh
sudo ./fangelsi install
```

This copies the binary to `/usr/local/bin/fangelsi` and installs a boot service:

- **systemd** (detected via `/run/systemd/system`): writes `/etc/systemd/system/fangelsi.service` and enables it. The unit runs `fangelsi boot` (start autostart jails), then `fangelsi supervise` (restart and health watching), and runs `fangelsi shutdown` on stop.
- **OpenRC** (otherwise): writes `/etc/init.d/fangelsi` and adds it to the default runlevel.

Run `sudo ./fangelsi install` again after upgrading the binary; it rewrites the files.

### Where files live

Everything is under `/var/fangelsi` (override with the environment variable `FANGELSI_BASE`):

```
/var/fangelsi/
  templates/alpine-x86_64.tar.gz     downloaded Alpine minirootfs (shared by all jails)
  jails/NAME/
    jail.conf                        the jail's configuration
    root/                            the jail's root filesystem
    config/                          files copied into the jail at every start
    jail.log                         output of the jail's start command
    pid  want  health  restarts      runtime state (see "How it works internally")
    inner.sh  seccomp.bpf            generated at start
  volumes/JAIL/VOLNAME/              persistent volume data
```

---

## Quick start: your first jail in five minutes

### 1. Write a template

Create `hello.tpl`:

```ini
[jail]
mem = 256M
forward = 8080:8080

[run]
cmd = httpd -f -p 8080 -h /www
restart = yes
health = tcp:8080

[build]
packages = busybox-extras
run = mkdir -p /www && echo '<h1>Hello from a jail</h1>' > /www/index.html
```

What it says:

- `[jail]`: at most 256 MB RAM, and publish host port 8080 to jail port 8080.
- `[run]`: start BusyBox's web server in the foreground, restart it if it dies, and check TCP port 8080 for health.
- `[build]`: once, when the jail is created, install `busybox-extras` (it provides `httpd`) and create a web page.

### 2. Validate, create, start

```sh
sudo ./fangelsi template check hello.tpl
sudo ./fangelsi create web --template hello.tpl
sudo ./fangelsi start web
```

The first `create` downloads the Alpine base image (about 3 MB) and caches it.

### 3. Look at it

```sh
sudo ./fangelsi list
curl http://10.10.0.2:8080          # the jail's own IP
curl http://localhost:8080          # the published host port
sudo ./fangelsi logs web
sudo ./fangelsi info web
```

Use the IP shown by `list`; the first jail gets `10.10.0.2`.

### 4. Go inside

```sh
sudo ./fangelsi console web          # shell as root inside the jail
sudo ./fangelsi console web app      # shell as the service user
```

### 5. Stop and remove

```sh
sudo ./fangelsi stop web
sudo ./fangelsi destroy web          # keeps volumes
sudo ./fangelsi destroy web --purge  # also removes volumes
```

---

## A guided tour

This section builds a small two-jail system and shows every major feature. It assumes you completed the quick start.

### Two jails that talk to each other

By default, jails cannot reach each other. We will build a "store" (a web server) and a "client" that is allowed to talk to it.

```sh
sudo ./fangelsi create store --template hello.tpl --forward ''
sudo ./fangelsi create client --cmd 'sleep 3600' --links store
sudo ./fangelsi create other  --cmd 'sleep 3600'
sudo ./fangelsi start store
sudo ./fangelsi start client
sudo ./fangelsi start other
```

Test:

```sh
sudo ./fangelsi exec client wget -qO- http://store:8080    # works: client links to store
sudo ./fangelsi exec other  wget -qO- -T 3 http://10.10.0.2:8080  # times out: not linked
sudo ./fangelsi exec client ping -c1 192.168.1.1           # fails: lan=no blocks private networks
```

- `--links store` writes `store` into the client's `/etc/hosts` and opens a one-way firewall rule from client to store.
- `other` has no link, so the firewall drops its packets.
- `lan = no` (the default) blocks the jail from reaching your home or office network (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`), while the internet remains reachable.

Look at the rules that make this happen:

```sh
sudo ./fangelsi firewall show
```

### Persistent data

```sh
sudo ./fangelsi set store mount=data:/var/lib/app
sudo ./fangelsi restart store
sudo ./fangelsi exec store sh -c 'echo keep-me > /var/lib/app/test.txt'
sudo ./fangelsi rebuild store                 # whole filesystem replaced
sudo ./fangelsi exec store cat /var/lib/app/test.txt     # still there
sudo ./fangelsi volumes
```

### Crash recovery

```sh
sudo ./fangelsi supervise &                    # or run `fangelsi install` for the service
sudo kill -9 $(cat /var/fangelsi/jails/store/pid)
sleep 5
sudo ./fangelsi list                           # store is up again
```

### Clean up

```sh
sudo ./fangelsi destroy client
sudo ./fangelsi destroy other
sudo ./fangelsi destroy store --purge
```

---

## Command reference

All commands need root. `NAME` is a jail name: lowercase letters, digits and `-`, starting with a letter, at most 31 characters.

### Overview

| Command | Purpose |
|---|---|
| `create NAME [options]` | Create a jail (optionally from a template) |
| `template check FILE` | Validate a template without creating anything |
| `start NAME` | Start a jail |
| `stop NAME` | Stop a jail |
| `restart NAME` | Stop, then start |
| `rebuild NAME [--reset]` | Recreate the filesystem from the template, keep volumes |
| `clone SRC NEW` | Copy a stopped jail |
| `destroy NAME [--purge]` | Delete a jail (and with `--purge`, its volumes) |
| `exec NAME [CMD...]` | Run a command inside a running jail, as root |
| `console NAME [USER]` | Interactive shell inside a running jail |
| `set NAME key=value...` | Change settings |
| `edit NAME` | Edit `jail.conf` in your editor, validated on save |
| `info NAME` | Show the full configuration and state |
| `diff NAME` | Compare the jail's settings with its template |
| `push NAME SRC DEST` | Copy a file or directory into a jail |
| `list` | Table of all jails |
| `logs NAME` | Last 50 lines of the jail's output |
| `volumes` | List all volumes |
| `volume rm JAIL NAME` | Delete one volume |
| `health NAME` | Run the health check once |
| `supervise` | Foreground loop: restart dead jails, run health checks |
| `firewall [sync\|show]` | Rebuild or print the firewall rules |
| `boot` | Start all jails with `autostart = 1` |
| `shutdown` | Stop all running jails |
| `install` | Install the script and the boot service |
| `doctor` | Check requirements |

### create

```
fangelsi create NAME [--template FILE] [--ip IP] [--mem 512M] [--pids N] [--cpu "QUOTA PERIOD"]
                     [--cmd CMD] [--workdir DIR] [--env K=V]... [--forward H:J,...]
                     [--links a,b] [--lan yes|no] [--mount NAME:/path]... [--tmpfs /path[:size]]...
                     [--user NAME|root] [--uid N] [--readonly] [--seccomp off|default|strict]
                     [--autostart] [--restart yes|no] [--health tcp:PORT|cmd:COMMAND]
```

- With `--template`, values from the template are loaded first, then any command-line option overrides them.
- `--env`, `--mount` and `--tmpfs` can be repeated.
- If you do not give `--ip`, the next free address in `10.10.0.2` - `10.10.0.254` is used.
- Settings not available as options (`restart_max`, `health_interval`, `health_retries`, `health_start`) are changed with `set` or in the template.
- When the template has `[build]` steps, they run now. If a step fails, the jail is removed again (volumes that did not exist before are removed too) and you get the error.

Without a template, you get a bare Alpine jail whose only job is `--cmd` (or nothing, in which case it just idles):

```sh
sudo ./fangelsi create sleepy --cmd 'sleep 3600' --mem 64M
```

### template check

```sh
fangelsi template check hello.tpl
```

Parses the file, rejects unknown sections and keys, validates every value, and checks that `copy` sources exist. Prints `template ok: ...` or the first error.

### start, stop, restart

```sh
fangelsi start NAME
fangelsi stop NAME
fangelsi restart NAME
```

`start` prints a one-line summary (IP, PID, user, limits, network policy, seccomp mode). It refuses to start a jail that is already running.

`stop` kills every process in the jail's cgroup, removes its port forwards, network namespace and veth device, and re-syncs the firewall. An **explicit stop** also marks the jail as "not wanted" so the supervisor will not restart it.

### rebuild

```sh
fangelsi rebuild NAME            # keep the jail's current settings
fangelsi rebuild NAME --reset    # take all settings from the template again (keeps the IP)
```

Only for jails created from a template. Steps:

1. Stop the jail (remembering whether it was running).
2. Move `root/` aside to `root.old/`.
3. Unpack a fresh Alpine base and re-run the template's `[build]` steps.
4. On success: delete `root.old/`, update the stored template hash, and restart the jail if it had been running.
5. On failure: delete the half-built root, **restore the old root and old config**, and report the error.

Kept across a rebuild: volumes, the per-jail `config/` directory, the IP, and (without `--reset`) all settings. Build steps run again, so make them **idempotent**, especially steps that write into volumes.

### clone

```sh
fangelsi clone SRC NEW
```

`SRC` must be stopped. The whole jail directory is copied (with reflinks when the filesystem supports them). The clone gets a new IP and no published ports. **Volumes are not copied**; the clone starts with empty volumes under its own name.

### destroy

```sh
fangelsi destroy NAME            # keeps volumes in /var/fangelsi/volumes/NAME
fangelsi destroy NAME --purge    # also deletes volumes
```

Kept volumes are re-attached automatically if you later create a jail with the same name and a volume of the same name. List them with `fangelsi volumes` (state `orphan`).

### exec and console

```sh
fangelsi exec NAME                       # /bin/sh -l as root
fangelsi exec NAME ps aux
fangelsi exec NAME sh -c 'echo hi > /tmp/x'
fangelsi console NAME                    # same as exec NAME, interactive shell
fangelsi console NAME app                # shell as user "app"
```

These join the jail's namespaces from the outside and are also added to the jail's cgroup, so resource limits apply to them. They are **not** subject to seccomp (see [Seccomp](#seccomp-syscall-filtering)).

`exec` always runs as root (jail root). Use `console NAME USER` to see the world as the service user does.

### set

```sh
fangelsi set NAME key=value [key=value ...]
```

Keys: `ip mem pids cpu forward autostart links lan readonly seccomp cmd workdir env user uid mount unmount tmpfs untmpfs restart restart_max health health_interval health_retries health_start`.

Special keys:

- `env=NAME=value` sets (or, with an empty value, removes) one environment variable.
- `mount=NAME:/path` adds or replaces a volume; `unmount=NAME` removes it from the config (data stays on disk).
- `tmpfs=/path[:size]` adds a RAM-backed mount; `untmpfs=/path` removes it.

Settings are validated before saving. Changes take effect at the next start; the command tells you when a restart is needed.

```sh
fangelsi set web mem=1G forward=8080:8080,8443:443
fangelsi set web env=LOG_LEVEL=debug
fangelsi set web health= restart=no     # clear the health check, disable restarts
```

### edit

Opens `jail.conf` in `$VISUAL`, then `$EDITOR`, then `vi`. The file is validated afterwards; on error your changes are reverted and the problem is printed.

### info and diff

`info` prints every setting, the volumes with their host paths, tmpfs mounts, the template path, whether the template changed since the build, and the PID.

`diff` compares the jail's settings against its template (re-reading the template file) and prints each difference, so you can see what drifted.

### push

```sh
fangelsi push NAME ./local-file /srv/file
fangelsi push NAME ./site /srv/site        # directories work
```

Copies from the host into the jail's root filesystem (works while running or stopped), creates parent directories, and sets ownership to jail root. Because it writes from the host, it works even with `readonly = yes`.

### list

Columns: `NAME STATE HEALTH IP USER MEM LAN RO SECCOMP BOOT VOL FORWARD`. `HEALTH` shows the supervisor's last verdict (`healthy`, `unhealthy (2/3)`, `gave up`) or `-`.

### logs

Prints the last 50 lines of `jail.log`, which holds the standard output and error of the jail's start command. The file is rewritten every time the jail starts.

### volumes and volume rm

```sh
fangelsi volumes
fangelsi volume rm JAIL NAME
```

`volumes` shows each volume's jail, name, state (`attached` = in the jail's config, `unused` = jail exists but no longer lists it, `orphan` = jail is gone), size and host path. `volume rm` deletes the data (the jail must not be running).

### health and supervise

```sh
fangelsi health NAME       # runs the check once; exit code 0 = healthy
fangelsi supervise         # long-running loop, normally started by the boot service
```

See [Restart policy, health checks and the supervisor](#restart-policy-health-checks-and-the-supervisor).

### firewall

```sh
fangelsi firewall show     # print the FANGELSI-FWD and FANGELSI-IN chains
fangelsi firewall sync     # rebuild them from the running jails
```

Fangelsi keeps the firewall in sync automatically on start and stop; `sync` is for recovery after you flushed iptables by hand.

### boot, shutdown, install, doctor

- `boot` starts every jail with `autostart = 1` that is not running.
- `shutdown` stops every running jail.
- `install` is described in [Installation](#installation).
- `doctor` checks requirements, including whether seccomp is available.

---

## Configuration reference

A jail's configuration is `/var/fangelsi/jails/NAME/jail.conf`. It is INI-style: `[sections]`, `key = value`, comment lines starting with `#` or `;`. Values are taken literally to the end of the line (no quoting needed).

Anything marked *template OK* may also appear in a template file. The `ip` key is only valid in `jail.conf`.

### [jail]

| Key | Default | Meaning |
|---|---|---|
| `ip` | next free | Address in `10.10.0.2` - `10.10.0.254`. Must be unique. (jail.conf only) |
| `mem` | `512M` | Memory limit (`memory.max`). Digits with optional `K`, `M`, `G`, or `max`. |
| `pids` | `512` | Maximum number of processes/threads (`pids.max`), or `max`. |
| `cpu` | `50000 100000` | CPU quota and period in microseconds (`cpu.max`). `50000 100000` = half of one core. `200000 100000` = two cores. `max 100000` = unlimited. |
| `forward` | empty | Port publishing: `HOSTPORT:JAILPORT[,HOSTPORT:JAILPORT...]`, TCP only. |
| `autostart` | `0` | `1` = started by `fangelsi boot`. |
| `links` | empty | Comma-separated jail names this jail may connect to. |
| `lan` | `no` | `yes` = may reach private/LAN address ranges. |
| `readonly` | `no` | `yes` = mount the root filesystem read-only. |
| `seccomp` | `off` | `off`, `default` or `strict`. |

### [run]

| Key | Default | Meaning |
|---|---|---|
| `cmd` | empty | The service command, one line, run by `sh`. Empty = the jail just idles. |
| `workdir` | empty | Absolute path to `cd` into before `cmd`. |
| `env` | none | `NAME=value`. May be repeated. |
| `user` | `app` | User the service runs as, or `root`. |
| `uid` | `1000` | UID of that user inside the jail (1 - 60000). |
| `restart` | `no` | `yes` = the supervisor restarts the jail if it dies or fails health checks. |
| `restart_max` | `5` | Maximum automatic restarts within a 10-minute window. |
| `health` | empty | `tcp:PORT` or `cmd:COMMAND`. |
| `health_interval` | `10` | Seconds between checks. |
| `health_retries` | `3` | Consecutive failures before the jail counts as unhealthy. |
| `health_start` | `5` | Grace period in seconds after the jail starts. |

### [volume]

| Key | Meaning |
|---|---|
| `mount = NAME:/path` | Persistent volume `NAME` mounted at `/path` in the jail. Repeatable. |
| `tmpfs = /path[:size]` | RAM-backed writable mount at `/path`. Size like `64m` (default `64m`). Repeatable. |

Path rules: absolute, no `..`, not `/`, and not under `/proc`, `/sys`, `/dev` or `/tmp` (`/tmp` is already a tmpfs). Volume names: letters, digits, `.`, `_`, `-`, up to 41 characters.

### [build] (templates only)

| Key | Meaning |
|---|---|
| `packages = a b c` | `apk add --no-cache a b c` inside the jail |
| `run = COMMAND` | `sh -c COMMAND` inside the jail, as root |
| `copy = SRC:/DEST` | Copy a host file or directory into the jail. A relative `SRC` is relative to the template file's directory. |

Steps run **in the order they appear**. Keys can be repeated.

### Complete example

```ini
[jail]
mem = 512M
pids = 256
cpu = 100000 100000
forward = 8080:8080
links = db
lan = no
readonly = yes
seccomp = default
autostart = 1

[run]
user = app
uid = 1000
workdir = /srv
env = APP_ENV=production
env = DB_HOST=db
cmd = python3 /srv/app.py
restart = yes
restart_max = 5
health = cmd:wget -q -O /dev/null http://127.0.0.1:8080/health
health_interval = 15
health_retries = 3
health_start = 10

[volume]
mount = data:/var/lib/app
tmpfs = /var/log:32m

[build]
packages = python3
copy = app.py:/srv/app.py
run = chmod 644 /srv/app.py
```

---

## Templates

A template is a config file (the sections above) plus `[build]` steps. It is a *recipe*: you can create many jails from one template.

### What happens during create

1. The Alpine base is unpacked into the new jail's `root/` and chowned to the jail's root UID.
2. If the template has `[build]` steps, Fangelsi starts the jail in **build mode**: network up, root filesystem **writable**, **no seccomp**, **no service command**, the service user created, volumes mounted.
3. Steps run one by one as root inside the jail. `packages` and `run` need network access (the jail has it, subject to the firewall).
4. The jail is stopped. If any step failed, the new jail is deleted.

### Template drift

The SHA-256 of the template is stored at creation. `info` and `diff` report `template changed since build (run: rebuild)` when the file has changed.

### Template rules

- No keys outside sections.
- `ip` is not allowed.
- `[build]` is only used at create and rebuild time.
- Paths in `copy` must have an absolute destination without `..`; the source must exist.

### Build steps are shell

`run = ...` goes through `sh -c`, so pipes, `&&` and redirections work. Because the file format is line-based, put long scripts into a file, copy it in, and run it:

```ini
[build]
copy = setup.sh:/opt/setup.sh
run = sh /opt/setup.sh
```

---

## Networking in depth

### The picture

```
                    internet / LAN
                         |
                    [ host NIC ]
                         |  (NAT: MASQUERADE)
                  +------+-------+
                  | fangelsi0    |  10.10.0.1/24  (bridge)
                  +--+----+---+--+
                     |    |   |
                  fh2|  fh3|   |fh4      veth pairs (host side)
                     |    |   |
        netns       eth0 eth0 eth0       (inside each jail)
   fangelsi-web  10.10.0.2 10.10.0.3 10.10.0.4
```

- Each jail has its own **network namespace** named `fangelsi-NAME`.
- A **veth pair** connects it to the bridge: `fhN` on the host side and `eth0` inside the jail, where `N` is the last number of the jail's IP.
- The host is `10.10.0.1`, the default gateway of every jail.
- Outbound traffic is NAT-ed (`MASQUERADE`) to the host's address.
- IPv4 only. The subnet `10.10.0.0/24` is fixed in this version.

### DNS

Each jail's `/etc/resolv.conf` is written at every start from the host's real nameservers (`/run/systemd/resolve/resolv.conf` if present, else `/etc/resolv.conf`, ignoring `127.x` loopback stubs). If none are found, `1.1.1.1` and `9.9.9.9` are used. The firewall allows DNS (port 53 UDP and TCP) to those servers only.

### The default policy

Everything is dropped unless a rule allows it. For traffic **forwarded through the host**, in this order (chain `FANGELSI-FWD`):

1. Allow established and related connections (replies).
2. Allow published ports: new connections that were DNAT-ed to a jail's published port.
3. Allow DNS to the host's nameservers.
4. Allow **links**: `client -> store` for each `links = store`.
5. **Drop jail-to-jail** traffic inside `10.10.0.0/24`.
6. For each running jail: if `lan = yes`, accept everything from it; if `lan = no`, **drop** traffic to the private ranges `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`.
7. Accept other traffic arriving from the bridge (the internet).
8. Drop everything else.

For traffic **addressed to the host itself** (chain `FANGELSI-IN`, jails reaching host services): accept established connections and ICMP (ping), drop everything else. A jail therefore cannot connect to SSH, databases or web services running on your host.

The chains are attached at the top of `FORWARD` and `INPUT` (for the bridge interface only), so they take effect before Docker or UFW rules for the same traffic. Other interfaces are untouched.

### Links (jail-to-jail)

```ini
[jail]
links = db, cache
```

- **One-way.** `app` with `links = db` can open connections to `db`. `db` cannot open connections to `app` (replies work, of course).
- The names appear in the jail's `/etc/hosts`, so `db` resolves to its IP.
- A link to a jail that does not exist only produces a warning.
- Links are checked when a jail starts and when the firewall is re-synced (every start and stop).

### LAN access

`lan = yes` removes the private-range blocks for that jail. Use it for services that must reach other machines on your network. It does not weaken the jail-to-jail rule: unlinked jails still cannot talk to each other.

### Publishing ports

```ini
[jail]
forward = 8080:80,8443:443
```

Creates DNAT rules in `PREROUTING` (traffic arriving from outside) and in `OUTPUT` (traffic from the host itself to `localhost:8080`), TCP only. Rules are added at start and removed at stop.

Things to know:

- Published ports are reachable from **anywhere that can reach the host**, not just localhost. If the host has a public IP, so does your service. Put a host firewall rule in front if you want it restricted.
- A jail can reach another jail's published port through the **host's public IP**, because that goes out and back in through NAT. This bypasses the no-jail-to-jail rule. If that matters, do not publish the port, or use links instead.
- UDP is not forwarded in this version.

### Inspecting the network

```sh
ip addr show fangelsi0
ip netns list
sudo ./fangelsi firewall show
sudo ip netns exec fangelsi-web ip addr
sudo ./fangelsi exec web ip route
```

---

## Storage: volumes, tmpfs, read-only root

### Why volumes?

A jail's root filesystem is disposable: `rebuild` replaces it, and `destroy` deletes it. Anything you want to keep (databases, uploads, state) belongs on a **volume**.

```ini
[volume]
mount = data:/var/lib/app
```

- The data lives on the host in `/var/fangelsi/volumes/JAIL/data`.
- It is bind-mounted into the jail at `/var/lib/app` every time the jail starts.
- A new volume directory is created automatically and **owned by the service user** (so a non-root service can write to it).
- Volumes survive `rebuild`, `restart` and `destroy` (without `--purge`).

Existing volume directories are never re-owned. If you switch a jail from `user = root` to `user = app`, fix ownership once:

```sh
sudo ./fangelsi exec NAME chown -R app /var/lib/app
```

Backups are plain files:

```sh
sudo tar -C /var/fangelsi/volumes/web -czf web-data.tgz data
```

Ownership on disk uses the jail's UID mapping: jail UID 1000 appears as UID 101000 on the host.

### tmpfs mounts

```ini
[volume]
tmpfs = /var/log:32m
```

A RAM-backed filesystem. Contents vanish at stop. Counts against the jail's memory limit. Mode is `1777` (world-writable, sticky), like `/tmp`.

`/tmp` is **always** a tmpfs, and so is `/dev`.

### Read-only root

```ini
[jail]
readonly = yes
```

The root filesystem is remounted read-only just before the jail's `pivot_root`. Writable places remain:

| Path | Why writable |
|---|---|
| `/tmp`, `/dev`, `/dev/shm` | always tmpfs |
| `/run`, `/var/tmp` | automatically tmpfs (16 MB) when `readonly = yes` |
| every `mount` volume | separate bind mount |
| every `tmpfs` entry | separate mount |

Effects:

- A compromised service cannot modify binaries, libraries or config in the jail.
- `apk add` inside the running jail fails (by design).
- Things that need to write somewhere (logs, caches, PID files) need a volume or tmpfs, for example `tmpfs = /var/log` or `tmpfs = /var/cache`.
- `[build]` steps always run with a **writable** root, and `push` and `rebuild` write from the host, so you can still change the jail's contents.
- A small empty `/.old` directory remains in a read-only jail (it cannot be removed after the remount). It is harmless.

### The per-jail `config/` overlay

Files placed in `/var/fangelsi/jails/NAME/config/` are copied over the jail's root at every start, preserving paths. For example, `config/etc/myapp.conf` appears as `/etc/myapp.conf`. This is handy for config that changes without a rebuild.

---

## Users and privileges inside a jail

### Non-root by default

Services run as an unprivileged user, `app` (UID 1000), unless you say otherwise.

```ini
[run]
user = app        # or any name, or "root"
uid = 1000
```

At each start Fangelsi makes sure the account exists (it adds entries to the jail's `passwd`, `group` and `shadow` files and creates `/home/USER`). The service is then launched through BusyBox `su` as that user. If the `uid` is already used by a different name in the jail's `passwd`, you get an error and should choose another.

**Opting out.** `user = root` runs the service as jail root. This is a supported choice (the goal is to let you do what you want), and Fangelsi prints a reminder when you start such a jail. Jail root is still **not** host root; see below.

### Two layers of "root"

| Inside the jail | On the host |
|---|---|
| root (UID 0) | UID 100000, an ordinary unprivileged user |
| `app` (UID 1000) | UID 101000 |
| any UID `n` (0 - 65535) | UID `100000 + n` |

The mapping covers 65,536 IDs. UIDs outside it do not exist for the jail.

### Capabilities

Even jail root loses these capabilities (they are removed from the bounding set): `sys_module`, `sys_rawio`, `sys_boot`, `sys_time`, `sys_ptrace`, `mknod`, `audit_control`, `mac_admin`, `mac_override`, `sys_pacct`, `syslog`.

In practice this means: no loading kernel modules, no raw hardware access, no rebooting, no changing the clock, no `ptrace` debugging (so `strace`/`gdb` will not work), no creating device nodes.

### Privileged ports

Non-root users normally cannot bind ports below 1024. Fangelsi sets `net.ipv4.ip_unprivileged_port_start=0` inside each jail's own network namespace, so your non-root service can listen on port 80 or 443. This affects only that jail.

### Devices

The jail gets its own minimal `/dev`: `null`, `zero`, `full`, `random`, `urandom`, `tty`, a private `devpts` (`/dev/pts`, `/dev/ptmx`), `/dev/shm`, and the usual `fd`, `stdin`, `stdout`, `stderr` links. No host disks, no GPUs, no `/sys` (it is not mounted).

---

## Resource limits

Limits are applied with cgroup v2 under `/sys/fs/cgroup/fangelsi-NAME`.

| Setting | File | Behaviour when exceeded |
|---|---|---|
| `mem` | `memory.max` | The kernel's out-of-memory killer kills processes in the jail. Other jails and the host are protected. |
| `pids` | `pids.max` | New processes or threads fail to start (`fork: Resource temporarily unavailable`). Protects against fork bombs. |
| `cpu` | `cpu.max` | The jail is throttled; it never uses more than quota/period of CPU time. |

```sh
sudo ./fangelsi set web mem=1G pids=1024 cpu="200000 100000"
sudo ./fangelsi restart web
cat /sys/fs/cgroup/fangelsi-web/memory.current     # live usage
```

Processes started by `exec` and `console` are added to the same cgroup, so they count against the limits too. Go and JVM programs sometimes size themselves from the host's RAM, not the cgroup limit; set `GOMEMLIMIT` or `-Xmx` accordingly.

---

## Seccomp syscall filtering

Seccomp makes chosen system calls fail. It is **off** by default.

```ini
[jail]
seccomp = default      # or strict, or off
```

| Mode | What is blocked |
|---|---|
| `off` | Nothing. |
| `default` | Kernel and hardware-level calls return `EPERM`: `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`, `delete_module`, `reboot`, `swapon`, `swapoff`, `acct`, `iopl`/`ioperm` (x86), `bpf`, `perf_event_open`, `userfaultfd`, `add_key`, `request_key`, `keyctl`, `open_by_handle_at`, `lookup_dcookie`, `settimeofday`, `clock_settime`, `clock_adjtime`, `adjtimex`. |
| `strict` | Everything in `default`, plus `unshare`, `setns`, and `clone` with any namespace flag (`clone3` returns `ENOSYS` so the C library falls back to `clone`). The jail cannot create nested namespaces. |

How it works:

- Fangelsi generates a classic-BPF filter itself (checking the CPU architecture first, and on x86_64 also rejecting the x32 syscall range) and writes it to `jails/NAME/seccomp.bpf`.
- The jail is started through `setpriv --seccomp-filter FILE`, after the namespaces are created, so the filter covers the jail's PID 1 and everything it starts.
- `no_new_privs` is also set: setuid binaries and file capabilities inside the jail cannot raise privileges.

Supported CPUs: x86_64 and aarch64. Other architectures get a clear error.

Check that it is active:

```sh
grep -E 'Seccomp|NoNewPrivs' /proc/$(cat /var/fangelsi/jails/NAME/pid)/status
# Seccomp: 2   Seccomp_filters: 1   NoNewPrivs: 1
```

Limits you should know:

- It is a **denylist**: everything not listed is allowed. It is a safety net, not a sandbox.
- `exec`, `console`, health `cmd:` checks and build steps run outside the filter, because they enter the jail from the host.
- `strict` breaks programs that sandbox themselves with namespaces (Chromium, Podman, Flatpak, some build tools).
- A wrong number in the table would block the wrong call. The numbers were checked against the Linux kernel's syscall tables for x86_64 and the asm-generic table used by aarch64.

---

## Restart policy, health checks and the supervisor

### The supervisor

`fangelsi supervise` is a loop that wakes every 2 seconds. It looks only at jails that are **wanted**:

- `start` marks a jail as wanted (file `jails/NAME/want`).
- An explicit `stop` (or `shutdown`) removes the mark.
- `rebuild`, `restart` and the supervisor's own restarts keep or recreate it correctly.

So a jail you stopped on purpose stays stopped, and a jail that died stays wanted.

If you ran `fangelsi install`, the boot service runs the supervisor for you. Otherwise run it by hand in a terminal or under `screen`/`tmux`.

### Restart policy

```ini
[run]
restart = yes
restart_max = 5
```

With `restart = yes`, a wanted jail that is not running is stopped cleanly and started again. There is no "on failure only" mode: the host cannot see the exit code of the jail's init process, so any death counts.

**Crash loop protection.** More than `restart_max` automatic restarts within 10 minutes makes the supervisor **give up**: it logs a message, removes the wanted mark, and `list` shows `gave up` in the HEALTH column. A manual `start` resets the counter.

### Health checks

```ini
[run]
health = tcp:8080
health_interval = 10
health_retries = 3
health_start = 5
```

| Type | How it works |
|---|---|
| `tcp:PORT` | The **host** opens a TCP connection to the jail's IP and port (3-second timeout). Success = healthy. |
| `cmd:COMMAND` | Runs `COMMAND` **inside the jail** as root with a 5-second timeout. Exit code 0 = healthy. |

Examples:

```ini
health = tcp:5432
health = cmd:wget -q -O /dev/null http://127.0.0.1:8080/health
health = cmd:test -S /run/app.sock
```

Timing: after a jail starts, the first check happens after about `health_start` seconds. After `health_retries` consecutive failures and with `restart = yes`, the jail is restarted. With `restart = no`, health checks only **report**.

`fangelsi list` shows the latest result; `fangelsi health NAME` runs one check right now and returns exit code 0 or 1, handy in scripts.

A TCP check only proves that something accepts connections. A hung process whose socket is still open passes. Use a `cmd:` check that exercises the service for stronger guarantees.

---

## Recipes and cookbook

These are starting points. They show how the features combine; adapt package names, ports and paths to your project. Always run `fangelsi template check FILE` first.

### 1. Go service (static binary)

Build on your machine without CGO so the binary does not depend on glibc:

```sh
CGO_ENABLED=0 go build -o myservice ./cmd/myservice
```

`go.tpl`:

```ini
[jail]
mem = 256M
forward = 8080:8080

[run]
user = app
cmd = /usr/local/bin/myservice --listen 0.0.0.0:8080
restart = yes
health = tcp:8080

[volume]
mount = data:/var/lib/myservice

[build]
copy = myservice:/usr/local/bin/myservice
```

The binary keeps its executable bit. Update it with `rebuild` (which re-copies it) or with `push`:

```sh
sudo ./fangelsi push go1 ./myservice /usr/local/bin/myservice
sudo ./fangelsi restart go1
```

### 2. Python service

```ini
[jail]
mem = 256M
forward = 8000:8000

[run]
workdir = /srv/app
env = PYTHONUNBUFFERED=1
cmd = python3 -m http.server 8000 --directory /srv/app
restart = yes
health = tcp:8000

[build]
packages = python3
run = mkdir -p /srv/app
copy = ./site:/srv/app
```

For a real application with dependencies:

```ini
[build]
packages = python3 py3-pip py3-virtualenv
copy = ./app:/srv/app
run = python3 -m venv /opt/venv && /opt/venv/bin/pip install -r /srv/app/requirements.txt
```

with `cmd = /opt/venv/bin/python /srv/app/main.py`. Packages that compile C extensions may need `build-base python3-dev` (`apk add`), at the cost of a larger jail.

### 3. Rust service

Build a static musl binary on the host:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

Then copy `target/x86_64-unknown-linux-musl/release/mytool` as in the Go recipe.

### 4. Node.js service

```ini
[jail]
mem = 384M
forward = 3000:3000

[run]
workdir = /srv/app
env = NODE_ENV=production
cmd = node server.js
restart = yes
health = tcp:3000

[build]
packages = nodejs npm
copy = ./app:/srv/app
run = cd /srv/app && npm ci --omit=dev
```

Build steps run as root, so files in `/srv/app` are root-owned but readable by `app`. If your app must write into its own directory, add `run = chown -R app /srv/app`, or better, give it a volume.

### 5. A web server with a custom config (nginx, non-root)

`nginx.conf` (it keeps every writable path in `/tmp`, so it runs as `app` without special permissions):

```nginx
worker_processes 1;
pid /tmp/nginx.pid;
error_log /dev/stderr;
events { worker_connections 256; }
http {
  include /etc/nginx/mime.types;
  access_log /dev/stdout;
  client_body_temp_path /tmp/cb;
  proxy_temp_path /tmp/pt;
  fastcgi_temp_path /tmp/fc;
  uwsgi_temp_path /tmp/uw;
  scgi_temp_path /tmp/sc;
  server { listen 80; root /srv/www; index index.html; }
}
```

`web.tpl`:

```ini
[jail]
forward = 80:80
readonly = yes

[run]
cmd = nginx -c /etc/nginx/fangelsi.conf -g 'daemon off;'
restart = yes
health = tcp:80

[build]
packages = nginx
copy = nginx.conf:/etc/nginx/fangelsi.conf
copy = ./www:/srv/www
```

The `cmd` line is stored literally, so the quotes around `daemon off;` just work.

### 6. An app and a database that only they can reach

Redis stands in for any database:

`redis.tpl`:

```ini
[run]
cmd = redis-server --bind 0.0.0.0 --protected-mode no --dir /data
restart = yes
health = cmd:redis-cli ping | grep -q PONG

[volume]
mount = data:/data

[build]
packages = redis
```

`api.tpl`:

```ini
[jail]
links = redis
forward = 8080:8080

[run]
env = REDIS_HOST=redis
cmd = /usr/local/bin/api
restart = yes
```

Because only `api` is linked to `redis` and nothing is published for `redis`, the database is reachable by exactly one jail. The `--protected-mode no` setting is fine here **because** of the firewall; do not copy it to a setup where the port is exposed.

Test the link: `sudo ./fangelsi exec api sh -c 'nc -zv redis 6379'` (install `netcat-openbsd` or use BusyBox `nc`).

### 7. Maximum-hardening profile

```ini
[jail]
mem = 256M
pids = 128
cpu = 50000 100000
lan = no
readonly = yes
seccomp = strict

[run]
user = app
cmd = /usr/local/bin/myservice
restart = yes
restart_max = 3

[volume]
mount = data:/var/lib/myservice
tmpfs = /var/log:16m
```

Everything is locked down: unprivileged user, read-only root, a single writable volume, no LAN, no new namespaces, no dangerous syscalls, small resource ceilings. Loosen individual settings as the service needs.

### 8. A jail that may reach your LAN

```ini
[jail]
lan = yes
```

For example, a jail that backs up files to a NAS at `192.168.1.20`. Keep it separate from internet-facing jails.

### 9. Starting jails at boot

```sh
sudo ./fangelsi set web autostart=1
sudo ./fangelsi install
sudo systemctl status fangelsi
```

`autostart` jails are started by `fangelsi boot` when the service starts. Jails with `restart = yes` that were running when the machine crashed are brought back by the supervisor as well, because their "wanted" mark is still on disk.

### 10. Changing a running service's config without a rebuild

```sh
mkdir -p /var/fangelsi/jails/web/config/etc
cp myapp.conf /var/fangelsi/jails/web/config/etc/myapp.conf
sudo ./fangelsi restart web
```

The `config/` overlay is copied into the jail at every start.

### 11. Updating the base image or packages

- **New Alpine base:** delete the cached image, then rebuild (or create new jails):

  ```sh
  sudo rm /var/fangelsi/templates/alpine-$(uname -m).tar.gz
  sudo ./fangelsi rebuild web
  ```

  The latest stable minirootfs is downloaded again.
- **Packages inside a running jail:** `sudo ./fangelsi exec web apk upgrade` (not possible with `readonly = yes`; use `rebuild`).

---

## How it works internally

This section is for people who want to audit, debug or extend Fangelsi.

### State files per jail

| File | Meaning |
|---|---|
| `jail.conf` | Configuration (rewritten by `set`, `edit`, `rebuild`). |
| `root/` | The jail's root filesystem. |
| `root.old/` | Exists only during a `rebuild`; restored if the rebuild fails. |
| `config/` | Overlay copied into `root/` at every start. |
| `pid` | PID (in the **host** PID namespace) of the jail's PID 1. |
| `want` | Present while the jail should be running. Used by the supervisor. |
| `health` | One line of text: the supervisor's latest verdict. |
| `restarts` | Timestamps of recent automatic restarts. |
| `jail.log` | Output of the jail's start command. |
| `inner.sh` | The script run inside the new namespaces (generated at start). |
| `seccomp.bpf` | The generated seccomp filter (when enabled). |

### Inherited file descriptors

At startup the program closes every file descriptor above 2 that it inherited from its parent, so nothing from the launching shell can leak into a jail. If any were closed, a one-line warning is printed.

### The start sequence

`fangelsi start NAME` does, in order:

1. Load and validate `jail.conf`; refuse if already running.
2. If seccomp is on: check that `setpriv` supports the filter option and generate `seccomp.bpf`.
3. Refresh `resolv.conf` and `/etc/hosts` in the jail; make sure the service user exists; create missing volume directories.
4. Make sure the bridge `fangelsi0` exists with `10.10.0.1/24`; enable IPv4 forwarding and bridge netfilter; add the NAT rule.
5. Create the cgroup `fangelsi-NAME` and write `memory.max`, `pids.max`, `cpu.max`.
6. Create the network namespace `fangelsi-NAME`, set its sysctls, create the veth pair, attach the host end to the bridge, move the other end in, name it `eth0`, assign the IP, set the default route via `10.10.0.1`.
7. Regenerate the firewall chains (including this jail), add DNAT rules for published ports, copy the `config/` overlay.
8. Write `/etc/fangelsi-start` (the service command with `cd`, `export`s and `su`) and `inner.sh`.
9. Fork and execute, all in one chain:

   ```
   ip netns exec fangelsi-NAME
     setpriv --bounding-set -sys_module,-sys_rawio,...
       unshare --user --map-users=0:100000:65536 --map-groups=0:100000:65536
               --setuid 0 --setgid 0 --pid --mount --uts --ipc --fork
               --mount-proc=ROOT/proc
         [setpriv --seccomp-filter seccomp.bpf]
           sh inner.sh
   ```
10. Find the PID of the jail's PID 1 (the child of the `unshare --fork` process), write it to `pid`, and move it into the cgroup.

### What `inner.sh` does (inside the new namespaces)

- Sets the hostname.
- Bind-mounts the jail root onto itself (so it is a mount point).
- Mounts a tmpfs on `/tmp` and a small tmpfs on `/dev`, creates the device files by bind-mounting the host's `null`, `zero`, `full`, `random`, `urandom`, `tty`, and mounts `devpts` and `/dev/shm`.
- Mounts the requested tmpfs paths and volumes.
- If read-only: remounts the root bind mount read-only.
- `pivot_root` into the jail root, lazily unmounts the old root, and `exec`s `/etc/fangelsi-start` (or `tail -f /dev/null` if there is no service command).

After `pivot_root`, the host's filesystem is no longer visible to the jail.

### Why `exec` and `console` work

They run `nsenter -t JAILPID -U -S UID -G GID -n -m -u -i -p -r -w`, joining the jail's user, network, mount, UTS, IPC and PID namespaces and adopting its root and working directory. Before that, the calling process is added to the jail's cgroup. They never pass through `setpriv`'s seccomp, which is why they are not filtered.

### How stop works

`cgroup.kill` is written (kills every process in the cgroup at once), the recorded PID is killed, DNAT rules are removed, the cgroup directory is removed, the network namespace and the host-side veth are deleted, and the firewall is regenerated without the jail.

### How the firewall is kept consistent

`firewall_sync` rebuilds both chains from scratch every time a jail starts or stops, from the configs of all running jails, and loads them atomically with `iptables-restore --noflush`. The jump rules at the top of `FORWARD` and `INPUT` are idempotent. Because it regenerates rather than patches, a flushed firewall is repaired by `fangelsi firewall sync`.

### Validation

Every setting is validated whenever a template is loaded, a jail is created, `set` or `edit` changes it, and a jail starts. Names and paths that end up in shell scripts are restricted to safe characters or shell-quoted. `cmd` and `env` values are single-quoted into the start script.

### Code layout

| File | Contents |
|---|---|
| `src/main.rs` | Entry point, root check, closing of inherited descriptors, the `bail!` and `sv!` helper macros |
| `src/util.rs` | Constants, error type, file and process helpers, libc declarations, cgroup writes |
| `src/config.rs` | `Conf` struct, INI parser, setters, validation, templates, load/save of `jail.conf` |
| `src/net.rs` | Bridge, NAT, port forwards, firewall generation and loading |
| `src/runtime.rs` | Alpine base download, users, generated scripts, `do_start`, build steps |
| `src/seccomp.rs` | Classic-BPF seccomp filter generator |
| `src/commands.rs` | Every CLI command, option parsing, usage text |
| `src/supervisor.rs` | Restart policy and health checks |
| `src/sha256.rs` | Minimal SHA-256 for template drift detection |

Adding a command means writing a function in `commands.rs` and adding one line to `dispatch` and to the usage text.

### Changing constants

The subnet (`SUBNET = "10.10.0"`), bridge name, UID base (`UIDBASE = 100000`), and Alpine mirror are constants at the top of `src/util.rs`. Change them **before** creating jails; existing jails keep their stored IPs and file ownership.

---

## Security model and honest limits

### What it is designed to do

Protect the host and neighbouring jails from a service that is buggy or has been exploited, and from ordinary mistakes: a runaway process, a memory leak, a compromised web app that tries to explore the network.

### Layers

1. **User namespace**: jail root is host UID 100000. Files it owns are owned by an unprivileged user from the host's point of view.
2. **Other namespaces**: separate process tree, mounts, hostname, IPC, network.
3. **`pivot_root`**: the host filesystem is not reachable.
4. **Capabilities** reduced (see above); **`no_new_privs`** when seccomp is on.
5. **Non-root service user** by default.
6. **cgroup limits** on memory, processes and CPU.
7. **Firewall**: default deny, explicit links, no LAN by default, host services unreachable.
8. **Optional**: read-only root, seccomp.

### What it does not do

- **It is not a virtual machine.** All jails and the host share one kernel. A kernel vulnerability reachable from inside the jail can defeat every layer above. Keep the host kernel updated.
- **Do not run hostile code you would not run in a container, and do not treat a jail as a hardened multi-tenant boundary.** For strongly untrusted workloads, use a VM or a microVM.
- **`/proc` is not masked** the way some container runtimes do it, and no `/sys` is mounted. The user namespace is the main protection for kernel interfaces.
- **Seccomp is a denylist and off by default.**
- **`exec`/`console` bypass seccomp** and run as jail root. Treat anyone who can run `fangelsi` (that is, root on the host) as fully trusted.
- **Published ports** are open to whatever can reach the host, and reachable from other jails via the host's public IP.
- **ICMP** to the host is allowed from jails.
- **IPv6** is not configured, filtered or forwarded.
- **The image is not verified beyond HTTPS.** The Alpine base image is downloaded from `dl-cdn.alpinelinux.org` over HTTPS and is not signature-checked by Fangelsi. `apk` verifies package signatures inside the jail.
- **Build steps run as jail root with network access.** Only use templates you trust.

### Recommendations

- Keep `user = app`; leave `lan = no`; only link what must talk.
- Use `readonly = yes` plus volumes for anything that does not need to write to its own root.
- Set `mem`, `pids` and `cpu` deliberately.
- Consider `seccomp = default` for network-facing services, `strict` when nothing inside needs namespaces.
- Do not publish ports you do not need; bind sensitive ones with a host firewall rule on top.
- Keep the host kernel and `util-linux` up to date.

---

## Troubleshooting

First steps for any problem:

```sh
sudo ./fangelsi doctor
sudo ./fangelsi list
sudo ./fangelsi logs NAME
sudo ./fangelsi info NAME
sudo ./fangelsi firewall show
```

| Symptom | Likely cause and fix |
|---|---|
| `run as root` | Use `sudo ./fangelsi ...`. |
| `doctor` shows `MISSING` | Install the package for that command (see [Requirements](#requirements)). |
| `util-linux ... TOO OLD (need 2.38+)` | `unshare --map-users` is missing. Upgrade util-linux or the distribution. |
| `jail failed to start:` followed by text | The text is the jail's own error output. Common: wrong mount path, missing cgroup v2, namespaces disabled by the kernel. |
| Jail starts, then exits at once | The service command ended. Run `logs NAME`. Make sure the service runs in the **foreground** (`nginx -g 'daemon off;'`, `httpd -f`). |
| Service works inside, not from outside | It listens on `127.0.0.1`. Bind to `0.0.0.0`. Also check `forward` and `firewall show`. |
| `curl localhost:PORT` works but remote machines cannot connect | Check the host firewall (UFW, firewalld) for the published port. |
| Jail has no internet | Check `list` shows the jail up; `sudo ./fangelsi exec NAME ping -c1 1.1.1.1`; then DNS: `exec NAME nslookup example.com`. Look for host rules rejecting forwarded traffic (`iptables -S FORWARD`). Run `firewall sync`. |
| Jails can reach each other without links | The `br_netfilter` module is missing: `doctor` reports it; `sudo modprobe br_netfilter`. |
| Jail cannot reach a LAN machine | Expected with `lan = no`. Set `lan = yes` if you want it. |
| `uid 1000 is already used inside NAME` | The Alpine base has a different user with that UID. Set `uid` to another value. |
| Service cannot write to its volume | The volume was created for a different user. `exec NAME chown -R app /path`. |
| `Read-only file system` errors | `readonly = yes`. Add a `mount` volume or a `tmpfs` for the path, or set `readonly = no`. |
| `can't bind port` for ports below 1024 | Should be allowed (the sysctl is set); check that the port is not already used in the jail. |
| `this util-linux has no 'setpriv --seccomp-filter'` | Upgrade util-linux, or use `seccomp = off`. |
| `seccomp is not supported on ARCH` | Only x86_64 and aarch64 are supported. |
| App crashes with `Operation not permitted` under seccomp | Try `default` instead of `strict`, or `off`, to confirm. Check `logs NAME`. |
| Jail did not restart after kill | Needs `restart = yes`, a running `supervise`, and the jail must have been started (not stopped) since the last explicit `stop`. `list` showing `gave up` means the restart limit was hit; `start NAME` resets it. |
| Binary built on glibc fails with `not found` | Alpine uses musl. Build statically or against musl. |
| `br_netfilter unavailable` warning | The kernel module is not available; jail-to-jail isolation cannot be enforced. Do not rely on isolation between jails until fixed. |
| Docker is installed and traffic is odd | Fangelsi inserts its own chains at the top of `FORWARD`/`INPUT` for `fangelsi0` only. Docker sets default policies and its own chains for its bridges; they do not normally conflict, but check `iptables -S FORWARD`. |
| After a crash, leftover devices | See below. |

### Manual cleanup after a crash

If the host crashed or you killed `fangelsi` mid-start, stale objects may remain. For a jail `NAME` whose IP ends in `N`:

```sh
sudo ip netns del fangelsi-NAME
sudo ip link del fhN
sudo rmdir /sys/fs/cgroup/fangelsi-NAME
sudo rm -f /var/fangelsi/jails/NAME/pid
sudo ./fangelsi firewall sync
```

A leftover `root.old/` directory is handled automatically by the next `rebuild`. (A `prune` command is planned; see [Roadmap](#roadmap).)

### Reading the generated pieces

```sh
cat /var/fangelsi/jails/NAME/inner.sh              # what runs inside the namespaces
sudo cat /var/fangelsi/jails/NAME/root/etc/fangelsi-start   # the start script
sudo ./fangelsi exec NAME cat /etc/hosts
```

---

## FAQ

**How is this different from Docker or Podman?**
Docker and Podman have image registries, layers, a build system and a large ecosystem. Fangelsi has none of that: one base image, one config file per jail, plain directories. It is for people who want something small enough to understand completely and who like the FreeBSD jail model (a named, persistent, host-like environment with its own IP).

**Can I use Docker images?**
No. The base is Alpine's minirootfs, and you add what you need with `apk` and `copy` steps.

**Why does every jail have its own IP instead of sharing the host's network?**
That is the jail model: you can run ten services all on port 80, give them stable addresses, and write firewall rules per jail.

**Can I change the subnet?**
Yes, by editing `$SUBNET` before creating jails. Only `/24` with `x.y.z` form is supported.

**Is IPv6 supported?**
Not yet. Jails get an IPv4 address only.

**Can I forward UDP?**
Not in this version. Only TCP ports can be published.

**Can I run systemd, Docker or a full init inside a jail?**
No. The jail's PID 1 is your service command (or an idle `tail`). Running a nested container runtime requires namespaces and syscalls the default setup blocks or does not support. For multiple processes, use a small supervisor such as `s6` or `runit` from `apk`, or a shell script as `cmd`.

**How do I run several processes in one jail?**
Use a shell command, e.g. `cmd = sh -c 'redis-server & exec myapp'`, or install a process supervisor with `apk` and use it as `cmd`.

**How do I get a root shell on the service's own files?**
`sudo ./fangelsi console NAME`. As the service user: `console NAME app`.

**What happens to the jail when the host reboots?**
Jails with `autostart = 1` start via the boot service. Others stay stopped. Jails left "wanted" by a crash with `restart = yes` are started by the supervisor.

**Can I move a jail to another machine?**
Stop it, copy `/var/fangelsi/jails/NAME` (and `/var/fangelsi/volumes/NAME`) with `tar --numeric-owner` or `rsync -aHAX --numeric-owner`, and place them in the same locations on the other host. Choose an IP that is free there.

**Does it work on Debian, Ubuntu, Arch, Fedora?**
It should on any recent distribution that meets the requirements. The author runs it on Parrot Linux. Distributions that restrict unprivileged user namespaces through security modules may need configuration; because Fangelsi runs as root, that restriction usually does not apply, but check `logs` if a jail refuses to start.

**Where do I put secrets?**
Do not put secrets in templates or `env` lines in files you commit. Use the per-jail `config/` overlay or a volume, with restrictive permissions, and keep it out of version control.

**Why Rust?**
It produces a single static binary, catches whole classes of bugs at compile time, opens files close-on-exec by default, and can call system interfaces directly. The port deliberately keeps the standard-library-only approach.

**Does the Rust version still call external programs?**
Yes, in this version: `ip`, `iptables`, `unshare`, `nsenter`, `setpriv`, `tar`, `cp`, `chown`, `pgrep`, `curl`/`wget`. Behavior and the on-disk format are identical to the original Perl version, so the two can manage the same jails. Replacing those calls with direct system calls is a planned step (see the roadmap).

**Why does the supervisor reap child processes?**
Each jail is started through a launcher process. The supervisor collects the exit status of launchers whose jails have died, so no zombie processes accumulate.

---

## Status and testing

> **Rust port.** This README describes the Rust version. It compiles with `cargo build --release`, and the bundled self-test (`tests/selftest.sh`, 25 checks) passes on Parrot Linux. The first run found one bug, a wrong `--mount-proc` argument, which is fixed. Everything not listed under "confirmed" below is still untested.

Fangelsi was developed and exercised step by step on Parrot Linux. What has been **confirmed working** on a real machine:

- Creating jails from a template, including `apk` package installation during the build.
- Per-jail IPs and the bridge/NAT network.
- Firewall behaviour: a linked jail reaches the store (`http://store:8080` returned content), an unlinked jail timed out, and a `lan = no` jail could not ping a private LAN address. `firewall show` printed the expected chains.
- Volumes: data written to a volume survived `rebuild` and `destroy`; `volumes` reported `attached` and then `orphan`; `volume rm` removed it.
- `rebuild` replacing the filesystem and restarting the jail.
- Automatic restart by the supervisor after the jail's PID 1 was killed with `kill -9`.
- Rust self-test (all 25 checks): create and start, links, LAN blocking, internet access, non-root service user, read-only root and writable `/tmp`, seccomp `strict` with `NoNewPrivs`, volume mount, destroy, orphan and `volume rm`.
- Seccomp: with `strict`, `unshare -U` failed with `Operation not permitted` inside the jail and succeeded with `off`; `/proc/PID/status` showed `Seccomp: 2`, `Seccomp_filters: 1`, `NoNewPrivs: 1` for `default`.

Written but **not yet separately verified** on a real machine (treat as untested until you try them): `tmpfs` mounts, `cmd:` and failing-health restarts, `clone`, `edit`, `push` into a running jail, the systemd and OpenRC service installers, `autostart`/`boot`, aarch64 seccomp numbers, and the `console NAME USER` shell.

### A self-test you can run

```sh
sudo ./fangelsi doctor

# isolation and links
sudo ./fangelsi create a --cmd 'sleep 3600' ; sudo ./fangelsi create b --cmd 'sleep 3600' --links a
sudo ./fangelsi start a ; sudo ./fangelsi start b
sudo ./fangelsi exec b ping -c1 -W2 a          # works (linked)
sudo ./fangelsi exec a ping -c1 -W2 10.10.0.3  # fails (not linked)
sudo ./fangelsi exec a ping -c1 -W2 1.1.1.1    # works (internet)

# non-root
sudo ./fangelsi exec a sh -c 'ps -o user,pid,args'   # sleep runs as app

# read-only root
sudo ./fangelsi set a readonly=yes && sudo ./fangelsi restart a
sudo ./fangelsi exec a touch /etc/x            # fails
sudo ./fangelsi exec a touch /tmp/x            # works

# limits
sudo ./fangelsi set a pids=20 && sudo ./fangelsi restart a
sudo ./fangelsi exec a sh -c 'for i in $(seq 1 40); do sleep 30 & done; echo done'   # some forks fail

sudo ./fangelsi destroy a ; sudo ./fangelsi destroy b
```

---

## Roadmap

Planned or under consideration, in rough priority order:

0. Replace the remaining external programs (`unshare`, `nsenter`, `setpriv`, `tar`, `cp`, `chown`, `pgrep`) with direct system calls, removing the generated `inner.sh` and the util-linux 2.38 requirement.
1. `logs -f` (follow), log rotation for `jail.log`.
2. `prune`: find and remove orphaned volumes, stale `root.old`, leftover veth devices, namespaces and cgroups.
3. A `status` command (bridge, firewall chains, supervisor, counts).
4. UDP port forwarding and IPv6.
5. Per-jail seccomp allowlists and seccomp for `exec`/`console`.
6. Snapshots and rollback (reflink-based).
7. Disk quotas for jails and volumes (filesystem dependent).
8. Custom subnets and multiple bridges.

---

## Glossary

| Term | Definition |
|---|---|
| **apk** | Alpine's package manager. |
| **BPF** | A tiny virtual machine in the kernel; seccomp filters are written as classic BPF programs. |
| **Bridge** | A virtual Layer-2 switch. Here, `fangelsi0`. |
| **Capability** | One privilege split off from root's total power. |
| **cgroup** | Control group: kernel mechanism for limiting and accounting resources of a set of processes. |
| **DNAT** | Destination NAT: rewriting the destination of incoming packets (used for port publishing). |
| **Host** | The real machine running Fangelsi. |
| **Jail** | An isolated environment with its own root filesystem, network identity and process tree. |
| **Link** | A one-way permission for one jail to open connections to another. |
| **Masquerade** | Source NAT using the outgoing interface's address; lets jails share the host's connection. |
| **minirootfs** | Alpine's minimal root filesystem tarball. |
| **Namespace** | A private view of a kernel resource (PIDs, mounts, network, users, ...). |
| **no_new_privs** | A process flag that prevents gaining privileges through `exec` of setuid files. |
| **pivot_root** | System call that swaps the root filesystem of the current mount namespace. |
| **Seccomp** | Kernel feature that restricts which system calls a process may make. |
| **Supervisor** | The `fangelsi supervise` loop that restarts jails and runs health checks. |
| **Template** | A file describing a jail's settings and build steps. |
| **tmpfs** | A filesystem that lives in RAM. |
| **User namespace** | Maps user IDs inside to different IDs outside so that inner root is an ordinary user outside. |
| **veth** | A virtual Ethernet cable with two ends; one end in the host, one in the jail. |
| **Volume** | A host directory mounted into a jail that persists across rebuilds. |
| **Wanted** | A jail that should be running; marked by `start`, cleared by explicit `stop`. |

---

## License and contributing
MIT

As the project owner, If you prefer a different name, Choose and do ndot forget to mention my project name `fangelsi`, and add a license file for your project before publishing (MIT, BSD-2-Clause or ISC are common choices for small tools). When reporting a problem, include the output of `fangelsi doctor`, `fangelsi info NAME`, `fangelsi logs NAME`, your kernel version (`uname -r`) and util-linux version (`unshare --version`).
