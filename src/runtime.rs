use crate::commands;
use crate::config::*;
use crate::net;
use crate::seccomp;
use crate::util::*;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

/// Jail launcher processes. They are kept so the supervisor can reap them
/// when a jail dies (otherwise they would linger as zombies).
static CHILDREN: Mutex<Vec<Child>> = Mutex::new(Vec::new());

pub fn reap_children() {
    if let Ok(mut v) = CHILDREN.lock() {
        v.retain_mut(|c| matches!(c.try_wait(), Ok(None)));
    }
}

// ---------- Alpine base ----------
fn download(url: &str, out: &str) -> Res<()> {
    if which("curl").is_some() {
        run_ok(&sv!["curl", "-fsSL", "-o", out, url])
    } else {
        run_ok(&sv!["wget", "-q", "-O", out, url])
    }
}

pub fn alpine_base() -> Res<PathBuf> {
    let arch = machine();
    let dir = base().join("templates");
    let tarball = dir.join(format!("alpine-{}.tar.gz", arch));
    if fs::metadata(&tarball).map(|m| m.len() > 0).unwrap_or(false) {
        return Ok(tarball);
    }
    make_path(&dir)?;
    let url_base = format!("{}/latest-stable/releases/{}", MIRROR, arch);
    let yaml = dir.join("releases.yaml");
    download(&format!("{}/latest-releases.yaml", url_base), &p2s(&yaml))?;

    let mut seen = false;
    let mut file: Option<String> = None;
    for line in slurp(&yaml).unwrap_or_default().lines() {
        if let Some(i) = line.find("flavor:") {
            if line[i + 7..].trim_start().starts_with("alpine-minirootfs") {
                seen = true;
            }
        }
        if seen {
            if let Some(i) = line.find("file:") {
                if let Some(tok) = line[i + 5..].split_whitespace().next() {
                    file = Some(tok.to_string());
                    break;
                }
            }
        }
    }
    let file = match file {
        Some(f) => f,
        None => bail!("cannot find Alpine minirootfs in release list"),
    };
    let part = dir.join(format!("alpine-{}.tar.gz.part", arch));
    download(&format!("{}/{}", url_base, file), &p2s(&part))?;
    fs::rename(&part, &tarball)?;
    Ok(tarball)
}

pub fn make_root(n: &str) -> Res<()> {
    let d = jdir(n);
    let t = alpine_base()?;
    make_path(d.join("root"))?;
    run_ok(&sv!["tar", "-xzf", p2s(&t), "-C", p2s(&d.join("root"))])?;
    spew(d.join("root/etc/resolv.conf"), &host_dns())?;
    spew(d.join("root/etc/hostname"), &format!("{}\n", n))?;
    run_ok(&sv![
        "chown",
        "-R",
        "-h",
        format!("{}:{}", UIDBASE, UIDBASE),
        p2s(&d.join("root"))
    ])
}

// ---------- users inside the jail ----------
fn has_name(text: &str, name: &str) -> bool {
    let prefix = format!("{}:", name);
    text.lines().any(|l| l.starts_with(&prefix))
}

fn has_id(text: &str, id: &str) -> bool {
    text.lines().any(|l| l.split(':').nth(2) == Some(id))
}

pub fn ensure_user(n: &str, c: &Conf) -> Res<()> {
    if c.user == "root" {
        return Ok(());
    }
    let (u, uid) = (c.user.as_str(), c.uid.as_str());
    let r = jdir(n).join("root");
    let pw = slurp(r.join("etc/passwd")).unwrap_or_default();
    let gr = slurp(r.join("etc/group")).unwrap_or_default();
    if !has_name(&pw, u) {
        if has_id(&pw, uid) {
            bail!("uid {} is already used inside {}; pick another uid", uid, n);
        }
        if has_id(&gr, uid) {
            bail!("gid {} is already used inside {}; pick another uid", uid, n);
        }
        append(
            r.join("etc/passwd"),
            &format!("{}:x:{}:{}:{}:/home/{}:/bin/sh\n", u, uid, uid, u, u),
        )?;
        if !has_name(&gr, u) {
            append(r.join("etc/group"), &format!("{}:x:{}:\n", u, uid))?;
        }
        append(
            r.join("etc/shadow"),
            &format!("{}:!:19000:0:99999:7:::\n", u),
        )?;
    }
    let home = r.join("home").join(u);
    if !home.is_dir() {
        make_path(&home)?;
        let owner = c.service_owner();
        chown_path(&home, owner, owner);
        chmod(&home, 0o755);
    }
    Ok(())
}

/// Returns (uid, gid, home) of a user inside the jail.
pub fn user_ids(n: &str, u: &str) -> Option<(u32, u32, String)> {
    let pw = slurp(jdir(n).join("root/etc/passwd"))?;
    let prefix = format!("{}:", u);
    for l in pw.lines() {
        if l.starts_with(&prefix) {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() >= 6 {
                let uid = f[2].parse::<u32>().ok()?;
                let gid = f[3].parse::<u32>().ok()?;
                return Some((uid, gid, f[5].to_string()));
            }
        }
    }
    None
}

// ---------- generated scripts ----------
pub fn inner_script(n: &str, r: &str, c: &Conf, idle: bool) -> String {
    let rq = sq(r);
    let ro = !idle && c.readonly == "yes";

    let vol_paths: HashSet<String> = c
        .volumes
        .iter()
        .filter_map(|v| v.split_once(':').map(|(_, p)| p.to_string()))
        .collect();

    let mut tm: BTreeMap<String, String> = BTreeMap::new();
    if !idle {
        for t in &c.tmpfs {
            let (p, s) = t.split_once(':').unwrap_or((t.as_str(), "64m"));
            tm.insert(p.to_string(), s.to_string());
        }
        if ro {
            for p in ["/run", "/var/tmp"] {
                if !vol_paths.contains(p) {
                    tm.entry(p.to_string()).or_insert_with(|| "16m".to_string());
                }
            }
        }
    }
    let mut tm_list: Vec<(String, String)> = tm.into_iter().collect();
    tm_list.sort_by_key(|(p, _)| p.len());
    let mut tfs = String::new();
    for (p, size) in &tm_list {
        let dst = sq(&format!("{}{}", r, p));
        tfs.push_str(&format!(
            "mkdir -p {}\nmount -t tmpfs -o mode=1777,size={} tmpfs {}\n",
            dst, size, dst
        ));
    }

    let mut vols: Vec<(String, String)> = c
        .volumes
        .iter()
        .filter_map(|v| {
            v.split_once(':')
                .map(|(a, b)| (a.to_string(), b.to_string()))
        })
        .collect();
    vols.sort_by_key(|(_, p)| p.len());
    let mut vol = String::new();
    for (vn, vp) in &vols {
        let dst = sq(&format!("{}{}", r, vp));
        let src = sq(&p2s(&vdir(n).join(vn)));
        vol.push_str(&format!("mkdir -p {}\nmount --bind {} {}\n", dst, src, dst));
    }

    let rodo = if ro {
        format!("mount -o remount,bind,ro {}\n", rq)
    } else {
        String::new()
    };

    format!(
        "set -e
hostname {n}
mount --bind {rq} {rq}
mount -t tmpfs -o mode=1777 tmpfs {rq}/tmp
mount -t tmpfs -o mode=755,size=2m tmpfs {rq}/dev
for x in null zero full random urandom tty; do
  : > {rq}/dev/$x
  mount --bind /dev/$x {rq}/dev/$x
done
mkdir -p {rq}/dev/pts {rq}/dev/shm
mount -t devpts -o newinstance,ptmxmode=0666,mode=620 devpts {rq}/dev/pts
mount -t tmpfs tmpfs {rq}/dev/shm
ln -sf pts/ptmx {rq}/dev/ptmx
ln -sf /proc/self/fd   {rq}/dev/fd
ln -sf /proc/self/fd/0 {rq}/dev/stdin
ln -sf /proc/self/fd/1 {rq}/dev/stdout
ln -sf /proc/self/fd/2 {rq}/dev/stderr
{tfs}{vol}
mkdir -p {rq}/.old
{rodo}
cd {rq}
pivot_root . .old
umount -l /.old
rmdir /.old 2>/dev/null || true
if [ -s /etc/{name}-start ]; then exec sh /etc/{name}-start; else exec tail -f /dev/null; fi
",
        n = n,
        rq = rq,
        tfs = tfs,
        vol = vol,
        rodo = rodo,
        name = NAME
    )
}

pub fn start_script(c: &Conf) -> String {
    if c.cmd.is_empty() {
        return String::new();
    }
    let mut body = String::new();
    if !c.workdir.is_empty() {
        body.push_str(&format!("cd {}\n", sq(&c.workdir)));
    }
    for e in &c.env {
        if let Some((k, v)) = e.split_once('=') {
            body.push_str(&format!("export {}={}\n", k, sq(v)));
        }
    }
    body.push_str(&format!("{}\n", c.cmd));
    if c.user == "root" {
        return body;
    }
    format!("exec su -s /bin/sh {} -c {}\n", c.user, sq(&body))
}

fn write_hosts(n: &str, c: &Conf) -> Res<()> {
    let mut t = format!("127.0.0.1 localhost\n::1 localhost\n{} {}\n", c.ip, n);
    for l in c.link_list() {
        if l == n {
            continue;
        }
        match load_conf(&l) {
            Ok(lc) => t.push_str(&format!("{} {}\n", lc.ip, l)),
            Err(_) => eprintln!("{}: {} links to '{}' which does not exist", NAME, n, l),
        }
    }
    spew(jdir(n).join("root/etc/hosts"), &t)
}

fn prepare_volumes(n: &str, c: &Conf) -> Res<()> {
    if c.volumes.is_empty() {
        return Ok(());
    }
    make_path(vdir(n))?;
    chmod(&base().join("volumes"), 0o755);
    chmod(&vdir(n), 0o755);
    let owner = c.service_owner();
    for v in &c.volumes {
        let vn = v.split(':').next().unwrap_or("");
        let src = vdir(n).join(vn);
        if src.is_dir() {
            continue;
        }
        make_path(&src)?;
        chown_path(&src, owner, owner);
        chmod(&src, 0o755);
    }
    Ok(())
}

/// Chown everything under `dir` (relative to `root`) to the jail's root user,
/// without following symlinks.
fn chown_mirror(dir: &Path, rel: &Path, root: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let r2 = rel.join(e.file_name());
            lchown_path(&root.join(&r2), UIDBASE, UIDBASE);
            if let Ok(ft) = e.file_type() {
                if ft.is_dir() {
                    chown_mirror(&e.path(), &r2, root);
                }
            }
        }
    }
}

fn overlay_config(n: &str) -> Res<()> {
    let cd = jdir(n).join("config");
    if !cd.is_dir() {
        return Ok(());
    }
    let r = jdir(n).join("root");
    run_ok(&sv![
        "cp",
        "-a",
        format!("{}/.", p2s(&cd)),
        format!("{}/", p2s(&r))
    ])?;
    chown_path(&r, UIDBASE, UIDBASE);
    chmod(&r, 0o755);
    chown_mirror(&cd, Path::new(""), &r);
    Ok(())
}

// ---------- starting a jail ----------
pub fn do_start(n: &str, c: &Conf, idle: bool) -> Res<u32> {
    let d = jdir(n);
    let oct = c.octet();
    let r = d.join("root");
    let ns = format!("{}-{}", NAME, n);
    let host_if = format!("fh{}", oct);
    let peer_if = format!("fp{}", oct);

    let mut sec: Vec<String> = Vec::new();
    if !idle && c.seccomp != "off" {
        if !seccomp::setpriv_has_seccomp() {
            bail!("this util-linux has no 'setpriv --seccomp-filter'; use seccomp = off or upgrade util-linux");
        }
        let bpf = seccomp::seccomp_filter(&c.seccomp)?;
        fs::write(d.join("seccomp.bpf"), &bpf)?;
        sec = sv!["setpriv", "--seccomp-filter", p2s(&d.join("seccomp.bpf"))];
    }

    spew(r.join("etc/resolv.conf"), &host_dns())?;
    write_hosts(n, c)?;
    ensure_user(n, c)?;
    prepare_volumes(n, c)?;
    net::setup_bridge()?;

    // cgroup
    cg_write(
        &format!("{}/cgroup.subtree_control", CG),
        "+memory +pids +cpu",
    );
    make_path(cg_path(n))?;
    cg_write(&format!("{}/memory.max", cg_path(n)), &c.mem);
    cg_write(&format!("{}/pids.max", cg_path(n)), &c.pids);
    cg_write(&format!("{}/cpu.max", cg_path(n)), &c.cpu);

    // network namespace + veth
    let _ = silent(&sv!["ip", "netns", "del", &ns]);
    let _ = silent(&sv!["ip", "link", "del", &host_if]);
    run_ok(&sv!["ip", "netns", "add", &ns])?;
    let _ = silent(&sv![
        "ip",
        "netns",
        "exec",
        &ns,
        "sysctl",
        "-qw",
        "net.ipv4.ping_group_range=0 2147483647"
    ]);
    let _ = silent(&sv![
        "ip",
        "netns",
        "exec",
        &ns,
        "sysctl",
        "-qw",
        "net.ipv4.ip_unprivileged_port_start=0"
    ]);
    run_ok(&sv![
        "ip", "link", "add", &host_if, "type", "veth", "peer", "name", &peer_if
    ])?;
    run_ok(&sv!["ip", "link", "set", &host_if, "master", BR, "up"])?;
    run_ok(&sv!["ip", "link", "set", &peer_if, "netns", &ns])?;
    let steps: Vec<Vec<String>> = vec![
        sv!["link", "set", "lo", "up"],
        sv!["link", "set", &peer_if, "name", "eth0"],
        sv!["addr", "add", format!("{}/24", c.ip), "dev", "eth0"],
        sv!["link", "set", "eth0", "up"],
        sv!["route", "add", "default", "via", format!("{}.1", SUBNET)],
    ];
    for s in &steps {
        let mut cmd = sv!["ip", "netns", "exec", &ns, "ip"];
        cmd.extend(s.iter().cloned());
        run_ok(&cmd)?;
    }
    net::firewall_sync(Some((n, c)))?;
    if !idle {
        net::forwards("add", c)?;
        overlay_config(n)?;
    }

    let start_file = r.join(format!("etc/{}-start", NAME));
    spew(
        &start_file,
        &if idle { String::new() } else { start_script(c) },
    )?;
    run_ok(&sv![
        "chown",
        "-h",
        format!("{}:{}", UIDBASE, UIDBASE),
        p2s(&start_file)
    ])?;
    make_path(r.join("dev"))?;
    make_path(r.join("proc"))?;
    make_path(r.join("tmp"))?;
    spew(d.join("inner.sh"), &inner_script(n, &p2s(&r), c, idle))?;

    // launch: netns -> drop capabilities -> new user/pid/mount/uts/ipc namespaces -> [seccomp] -> sh
    let log = File::create(d.join("jail.log"))?;
    let log2 = log.try_clone()?;
    let mut args: Vec<String> = sv![
        "netns",
        "exec",
        &ns,
        "setpriv",
        "--bounding-set",
        DROP,
        "unshare",
        "--user",
        format!("--map-users=0:{}:65536", UIDBASE),
        format!("--map-groups=0:{}:65536", UIDBASE),
        "--setuid",
        "0",
        "--setgid",
        "0",
        "--pid",
        "--mount",
        "--uts",
        "--ipc",
        "--fork",
        format!("--mount-proc={}/proc", p2s(&r))
    ];
    args.extend(sec);
    args.push("sh".to_string());
    args.push(p2s(&d.join("inner.sh")));

    let mut cmd = Command::new("ip");
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log2));
    unsafe {
        cmd.pre_exec(|| {
            do_setsid();
            Ok(())
        });
    }
    let child = cmd
        .spawn()
        .map_err(|e| Error(format!("cannot start jail: {}", e)))?;
    let launcher = child.id();
    if let Ok(mut v) = CHILDREN.lock() {
        v.push(child);
    }

    let mut jpid: Option<u32> = None;
    for _ in 0..40 {
        sleep_ms(100);
        let out = capture(&sv!["pgrep", "-P", launcher.to_string()]);
        if let Some(first) = out.lines().next() {
            if let Ok(p) = first.trim().parse::<u32>() {
                jpid = Some(p);
                break;
            }
        }
    }
    let jpid = match jpid {
        Some(p) => p,
        None => {
            let logtxt = slurp(d.join("jail.log")).unwrap_or_default();
            let _ = commands::stop(n, true);
            bail!("jail failed to start:\n{}", logtxt);
        }
    };
    spew(d.join("pid"), &format!("{}\n", jpid))?;
    cg_add(n, jpid);
    Ok(jpid)
}

// ---------- entering a running jail ----------
pub fn nsenter_cmd(n: &str, uid: u32, gid: u32) -> Res<Vec<String>> {
    let pid = match pid_of(n) {
        Some(p) => p,
        None => bail!("{} is not running", n),
    };
    Ok(sv![
        "nsenter", "-t", pid, "-U", "-S", uid, "-G", gid, "-n", "-m", "-u", "-i", "-p", "-r", "-w"
    ])
}

pub fn jail_run(n: &str, cmd: &[String]) -> Res<()> {
    let mut full = nsenter_cmd(n, 0, 0)?;
    full.extend(cmd.iter().cloned());
    match Command::new(&full[0]).args(&full[1..]).status() {
        Ok(s) if s.success() => Ok(()),
        _ => bail!("step failed: {}", cmd.join(" ")),
    }
}

pub fn copy_in(n: &str, src: &Path, dst: &str) -> Res<()> {
    if !dst.starts_with('/') || dst.split('/').any(|c| c == "..") {
        bail!("destination must be an absolute path without '..'");
    }
    if !src.exists() {
        bail!("no such file: {}", src.display());
    }
    let target = PathBuf::from(format!("{}/root{}", p2s(&jdir(n)), dst));
    if let Some(parent) = target.parent() {
        let made = make_path(parent)?;
        for m in made {
            chown_path(&m, UIDBASE, UIDBASE);
        }
    }
    run_ok(&sv!["cp", "-a", p2s(src), p2s(&target)])?;
    run_ok(&sv![
        "chown",
        "-R",
        "-h",
        format!("{}:{}", UIDBASE, UIDBASE),
        p2s(&target)
    ])
}

pub fn build_jail(n: &str, c: &Conf, secs: &Secs, dir: &Path) -> Res<()> {
    let steps = ini_all(secs, "build");
    if steps.is_empty() {
        return Ok(());
    }
    println!("building {} ...", n);
    let result: Res<()> = (|| {
        do_start(n, c, true)?;
        for (k, v) in &steps {
            match k.as_str() {
                "packages" => {
                    let mut cmd = sv!["apk", "add", "--no-cache"];
                    for p in v.split_whitespace() {
                        cmd.push(p.to_string());
                    }
                    jail_run(n, &cmd)?;
                }
                "run" => jail_run(n, &sv!["sh", "-c", v])?,
                "copy" => {
                    if let Some((src, dst)) = v.split_once(':') {
                        let s = if src.starts_with('/') {
                            PathBuf::from(src)
                        } else {
                            dir.join(src)
                        };
                        copy_in(n, &s, dst)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    })();
    let _ = commands::stop(n, true);
    match result {
        Ok(()) => Ok(()),
        Err(e) => bail!("build failed: {}", e),
    }
}
