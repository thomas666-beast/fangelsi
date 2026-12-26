use crate::config::*;
use crate::net;
use crate::runtime::*;
use crate::seccomp;
use crate::sha256::sha256_hex;
use crate::supervisor;
use crate::util::*;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

// ---------- usage ----------
pub fn usage() -> ! {
    let text = r#"usage: fangelsi COMMAND [args]
  create NAME [--template FILE] [--ip IP] [--mem 512M] [--pids N] [--cpu "Q P"]
              [--cmd CMD] [--workdir DIR] [--env K=V]... [--forward 8080:80,...]
              [--links a,b] [--lan yes|no] [--mount NAME:/path]... [--tmpfs /path[:size]]...
              [--user NAME|root] [--uid N] [--readonly] [--seccomp off|default|strict]
              [--autostart] [--restart yes|no] [--health tcp:PORT|cmd:COMMAND]
  template check FILE  validate a template file
  rebuild NAME [--reset]  recreate the jail's filesystem from its template, keep volumes
  clone SRC NEW        copy a jail (new IP, empty volumes)
  start|stop|restart NAME
  destroy NAME [--purge]  remove a jail (volumes are kept unless --purge)
  exec NAME [CMD...]   run a command in a jail as root (not seccomp-filtered)
  console NAME [USER]  shell inside a jail (default root; give the service user to test as it)
  set NAME key=value.. keys: ip mem pids cpu forward autostart links lan readonly seccomp cmd workdir
                        env user uid mount unmount tmpfs untmpfs restart restart_max
                        health health_interval health_retries health_start
  edit NAME            edit jail.conf in $EDITOR (validated)
  info NAME            resolved config and template state
  diff NAME            jail config vs its template
  push NAME SRC DEST   copy a file or directory into the jail
  volumes              list all volumes (attached / unused / orphan)
  volume rm JAIL NAME  delete one volume's data
  health NAME          run the jail's health check once
  supervise            watch jails: restart dead ones, run health checks
  firewall [sync|show] rebuild or show the firewall chains
  list | logs NAME
  boot | shutdown      start autostart jails / stop all
  install              install to /usr/local/bin and enable boot service (runs boot + supervise)
  doctor               check required tools

Services run as the non-root user 'app' (uid 1000) by default; use user = root to opt out.
readonly = yes mounts the root filesystem read-only (volumes, /tmp, /run, /var/tmp stay writable).
seccomp = default blocks dangerous syscalls (kexec, modules, bpf, keyring, perf, ...);
          strict also blocks creating new namespaces. Default is off.
Volumes live in {BASE}/volumes/JAIL/NAME and survive rebuild and destroy.
Network: a jail reaches the internet and its DNS only; links = a,b adds jails, lan = yes adds private networks.
Per-jail files in {BASE}/jails/NAME/config/ are copied into the jail at every start.
restart = yes makes 'supervise' restart a jail that died or failed its health check.
"#;
    eprint!("{}", text.replace("{BASE}", &p2s(&base())));
    exit(1);
}

// ---------- option parsing ----------
pub struct Opts {
    vals: HashMap<String, String>,
    lists: HashMap<String, Vec<String>>,
    flags: HashSet<String>,
}

impl Opts {
    pub fn val(&self, k: &str) -> Option<&String> {
        self.vals.get(k)
    }
    pub fn list(&self, k: &str) -> Vec<String> {
        self.lists.get(k).cloned().unwrap_or_default()
    }
    pub fn flag(&self, k: &str) -> bool {
        self.flags.contains(k)
    }
}

pub fn parse_opts(args: &[String], vals: &[&str], lists: &[&str], flags: &[&str]) -> Res<Opts> {
    let mut o = Opts {
        vals: HashMap::new(),
        lists: HashMap::new(),
        flags: HashSet::new(),
    };
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let name = match a.strip_prefix("--") {
            Some(x) => x,
            None => bail!("unexpected argument: {}", a),
        };
        let (key, inline) = match name.split_once('=') {
            Some((k, v)) => (k, Some(v.to_string())),
            None => (name, None),
        };
        if flags.contains(&key) {
            o.flags.insert(key.to_string());
            i += 1;
            continue;
        }
        let is_list = lists.contains(&key);
        if !is_list && !vals.contains(&key) {
            bail!("unknown option: --{}", key);
        }
        let v = match inline {
            Some(v) => v,
            None => {
                i += 1;
                match args.get(i) {
                    Some(x) => x.clone(),
                    None => bail!("option --{} needs a value", key),
                }
            }
        };
        if is_list {
            o.lists.entry(key.to_string()).or_default().push(v);
        } else {
            o.vals.insert(key.to_string(), v);
        }
        i += 1;
    }
    Ok(o)
}

fn name_arg(a: &[String]) -> Res<&str> {
    match a.get(0) {
        Some(n) => {
            valid_name(n)?;
            Ok(n.as_str())
        }
        None => usage(),
    }
}

// ---------- dispatch ----------
pub fn dispatch(cmd: &str, a: &[String]) -> Res<()> {
    match cmd {
        "create" => cmd_create(a),
        "rebuild" => cmd_rebuild(a),
        "clone" => cmd_clone(a),
        "start" => {
            let n = name_arg(a)?;
            start(n, false)
        }
        "stop" => {
            let n = name_arg(a)?;
            stop(n, false)
        }
        "restart" => {
            let n = name_arg(a)?;
            stop(n, false)?;
            start(n, false)
        }
        "destroy" => cmd_destroy(a),
        "exec" => cmd_exec(a),
        "console" => cmd_console(a),
        "set" => cmd_set(a),
        "edit" => cmd_edit(a),
        "push" => cmd_push(a),
        "volumes" => cmd_volumes(),
        "volume" => cmd_volume(a),
        "firewall" => cmd_firewall(a),
        "list" => cmd_list(),
        "info" => cmd_info(a),
        "diff" => cmd_diff(a),
        "logs" => cmd_logs(a),
        "template" => cmd_template(a),
        "boot" => cmd_boot(),
        "shutdown" => cmd_shutdown(),
        "install" => cmd_install(),
        "doctor" => cmd_doctor(),
        "supervise" => supervisor::run(),
        "health" => cmd_health(a),
        _ => usage(),
    }
}

// ---------- create / rebuild / clone ----------
fn cmd_create(a: &[String]) -> Res<()> {
    let n = name_arg(a)?;
    let o = parse_opts(
        &a[1..],
        &[
            "template", "ip", "mem", "pids", "cpu", "cmd", "forward", "workdir", "links", "lan",
            "user", "uid", "restart", "health", "seccomp",
        ],
        &["env", "mount", "tmpfs"],
        &["autostart", "readonly"],
    )?;
    let d = jdir(n);
    if d.exists() {
        bail!("jail exists: {}", n);
    }

    let mut c = Conf::new();
    let mut tpl: Option<Template> = None;
    if let Some(t) = o.val("template") {
        let tp = load_template(t)?;
        c = tp.conf.clone();
        c.template = tp.path.clone();
        c.template_hash = tp.hash.clone();
        tpl = Some(tp);
    }
    for k in [
        "mem", "pids", "cpu", "forward", "cmd", "workdir", "links", "lan", "user", "uid",
        "restart", "health", "seccomp",
    ] {
        if let Some(v) = o.val(k) {
            c.set(k, v);
        }
    }
    if o.flag("autostart") {
        c.autostart = "1".to_string();
    }
    if o.flag("readonly") {
        c.readonly = "yes".to_string();
    }
    for e in o.list("env") {
        set_env(&mut c, &e)?;
    }
    for m in o.list("mount") {
        set_mount(&mut c, &m)?;
    }
    for t in o.list("tmpfs") {
        set_tmpfs(&mut c, &t)?;
    }
    c.ip = match o.val("ip") {
        Some(v) => v.clone(),
        None => alloc_ip()?,
    };
    validate_conf(&c, n, false)?;

    let had_vol = vdir(n).exists();
    make_path(&d)?;
    chmod(&base(), 0o755);
    chmod(&base().join("jails"), 0o755);
    chmod(&d, 0o755);
    make_root(n)?;
    make_path(d.join("config"))?;
    save_conf(n, &c)?;
    if let Some(tp) = &tpl {
        if let Err(e) = build_jail(n, &c, &tp.secs, &tp.dir) {
            remove_tree(&d);
            if !had_vol {
                remove_tree(vdir(n));
            }
            bail!("{} (jail removed)", e);
        }
    }
    println!("created {}  ip={}  user={}", n, c.ip, c.user);
    Ok(())
}

fn cmd_rebuild(a: &[String]) -> Res<()> {
    let n = name_arg(a)?;
    let o = parse_opts(&a[1..], &[], &[], &["reset"])?;
    let d = jdir(n);
    let mut c = load_conf(n)?;
    if c.template.is_empty() {
        bail!("{} was not created from a template", n);
    }
    let tp = load_template(&c.template)?;

    let bakconf = slurp(d.join("jail.conf")).unwrap_or_default();
    if o.flag("reset") {
        let ip = c.ip.clone();
        c = tp.conf.clone();
        c.ip = ip;
        c.template = tp.path.clone();
    }
    c.template_hash = tp.hash.clone();
    validate_conf(&c, n, false)?;

    let (root, old) = (d.join("root"), d.join("root.old"));
    if old.is_dir() {
        if root.is_dir() {
            remove_tree(&old);
        } else {
            let _ = fs::rename(&old, &root);
        }
    }
    let was = pid_of(n).is_some();
    let _ = stop(n, true);
    fs::rename(&root, &old).map_err(|e| Error(format!("cannot move old root: {}", e)))?;
    let result: Res<()> = (|| {
        make_root(n)?;
        save_conf(n, &c)?;
        build_jail(n, &c, &tp.secs, &tp.dir)?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = stop(n, true);
        remove_tree(&root);
        let _ = fs::rename(&old, &root);
        let _ = spew(d.join("jail.conf"), &bakconf);
        bail!("{} (old jail restored)", e);
    }
    remove_tree(&old);
    println!(
        "rebuilt {} from {}{}",
        n,
        tp.path,
        if o.flag("reset") {
            " (settings reset to template)"
        } else {
            ""
        }
    );
    if was {
        start(n, false)?;
    }
    Ok(())
}

fn cmd_clone(a: &[String]) -> Res<()> {
    let src = name_arg(a)?;
    let new = match a.get(1) {
        Some(x) => x.as_str(),
        None => usage(),
    };
    valid_name(new)?;
    if pid_of(src).is_some() {
        bail!("stop {} before cloning", src);
    }
    let mut c = load_conf(src)?;
    if jdir(new).exists() {
        bail!("jail exists: {}", new);
    }
    run_ok(&sv![
        "cp",
        "-a",
        "--reflink=auto",
        p2s(&jdir(src)),
        p2s(&jdir(new))
    ])?;
    for f in ["pid", "jail.log", "want", "health", "restarts"] {
        let _ = fs::remove_file(jdir(new).join(f));
    }
    c.ip = alloc_ip()?;
    c.forward = String::new();
    save_conf(new, &c)?;
    spew(jdir(new).join("root/etc/hostname"), &format!("{}\n", new))?;
    println!(
        "cloned {} -> {}  ip={}{}",
        src,
        new,
        c.ip,
        if c.volumes.is_empty() {
            ""
        } else {
            "  (volumes start empty)"
        }
    );
    Ok(())
}

// ---------- start / stop ----------
pub fn start(n: &str, internal: bool) -> Res<()> {
    let c = load_conf(n)?;
    validate_conf(&c, n, false)?;
    if pid_of(n).is_some() {
        bail!("{} is already running", n);
    }
    let pid = do_start(n, &c, false)?;
    spew(jdir(n).join("want"), "1\n")?;
    if !internal {
        let _ = fs::remove_file(jdir(n).join("restarts"));
        let _ = fs::remove_file(jdir(n).join("health"));
    }
    let mut line = format!(
        "started {}  ip={}  pid={}  user={}  mem={}  pids={}  lan={}  readonly={}  seccomp={}",
        n, c.ip, pid, c.user, c.mem, c.pids, c.lan, c.readonly, c.seccomp
    );
    if !c.links.is_empty() {
        line.push_str(&format!("  links={}", c.links));
    }
    if !c.volumes.is_empty() {
        line.push_str(&format!("  volumes={}", c.volumes.len()));
    }
    println!("{}", line);
    if c.user == "root" && !c.cmd.is_empty() {
        println!(
            "note: the service runs as root inside the jail; set user = app to run it as non-root"
        );
    }
    Ok(())
}

pub fn stop(n: &str, quiet: bool) -> Res<()> {
    let c = load_conf(n)?;
    let pid = pid_of(n);
    cg_write(&format!("{}/cgroup.kill", cg_path(n)), "1");
    if let Some(p) = pid {
        kill_pid(p, 9);
    }
    let _ = fs::remove_file(jdir(n).join("pid"));
    let _ = fs::remove_file(jdir(n).join("health"));
    if !quiet {
        let _ = fs::remove_file(jdir(n).join("want"));
    }
    let _ = net::forwards("del", &c);
    for _ in 0..20 {
        let cg = PathBuf::from(cg_path(n));
        if !cg.is_dir() || fs::remove_dir(&cg).is_ok() {
            break;
        }
        sleep_ms(100);
    }
    let _ = silent(&sv!["ip", "netns", "del", format!("{}-{}", NAME, n)]);
    let _ = silent(&sv!["ip", "link", "del", format!("fh{}", c.octet())]);
    let _ = net::firewall_sync(None);
    if !quiet {
        println!("stopped {}", n);
    }
    Ok(())
}

fn cmd_destroy(a: &[String]) -> Res<()> {
    let n = name_arg(a)?;
    let o = parse_opts(&a[1..], &[], &[], &["purge"])?;
    load_conf(n)?;
    let _ = stop(n, true);
    remove_tree(jdir(n));
    if o.flag("purge") {
        remove_tree(vdir(n));
        println!("destroyed {} (volumes removed)", n);
    } else if vdir(n).exists() {
        println!("destroyed {} (volumes kept in {})", n, vdir(n).display());
    } else {
        println!("destroyed {}", n);
    }
    Ok(())
}

// ---------- entering a jail ----------
fn cmd_exec(a: &[String]) -> Res<()> {
    let n = name_arg(a)?;
    let mut cmd: Vec<String> = a[1..].to_vec();
    if cmd.is_empty() {
        cmd = sv!["/bin/sh", "-l"];
    }
    let mut full = nsenter_cmd(n, 0, 0)?;
    full.extend(cmd);
    cg_add(n, std::process::id());
    let err = Command::new(&full[0]).args(&full[1..]).exec();
    bail!("nsenter failed: {}", err)
}

fn cmd_console(a: &[String]) -> Res<()> {
    let n = name_arg(a)?;
    let user = a.get(1).map(|s| s.as_str()).unwrap_or("root");
    let (mut uid, mut gid, mut home) = (0u32, 0u32, "/root".to_string());
    if user != "root" {
        match user_ids(n, user) {
            Some((u, g, h)) => {
                uid = u;
                gid = g;
                home = h;
            }
            None => bail!("no such user in {}: {}", n, user),
        }
    }
    let mut full = nsenter_cmd(n, uid, gid)?;
    if uid != 0 {
        full.extend(sv![
            "env",
            format!("HOME={}", home),
            format!("USER={}", user),
            format!("LOGNAME={}", user)
        ]);
    }
    full.extend(sv!["/bin/sh", "-l"]);
    cg_add(n, std::process::id());
    let err = Command::new(&full[0]).args(&full[1..]).exec();
    bail!("nsenter failed: {}", err)
}

// ---------- configuration commands ----------
fn cmd_set(a: &[String]) -> Res<()> {
    let n = name_arg(a)?;
    if a.len() < 2 {
        usage();
    }
    let mut c = load_conf(n)?;
    for kv in &a[1..] {
        let (k, v) = match kv.split_once('=') {
            Some(x) => x,
            None => bail!("bad setting: {}", kv),
        };
        if k.is_empty() || !k.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
            bail!("bad setting: {}", kv);
        }
        match k {
            "env" => set_env(&mut c, v)?,
            "mount" => set_mount(&mut c, v)?,
            "unmount" => c.volumes.retain(|m| m.split(':').next().unwrap_or("") != v),
            "tmpfs" => set_tmpfs(&mut c, v)?,
            "untmpfs" => c.tmpfs.retain(|t| t.split(':').next().unwrap_or("") != v),
            _ => {
                if k == "ip" || JAIL_KEYS.contains(&k) || RUN_KEYS.contains(&k) {
                    c.set(k, v);
                } else {
                    bail!("unknown setting: {}", k);
                }
            }
        }
    }
    validate_conf(&c, n, false)?;
    save_conf(n, &c)?;
    if pid_of(n).is_some() {
        println!("saved (restart {} to apply)", n);
    } else {
        println!("saved");
    }
    Ok(())
}

fn cmd_edit(a: &[String]) -> Res<()> {
    let n = name_arg(a)?;
    load_conf(n)?;
    let f = jdir(n).join("jail.conf");
    let bak = slurp(&f).unwrap_or_default();
    let ed = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| "vi".to_string());
    let parts: Vec<&str> = ed.split_whitespace().collect();
    if parts.is_empty() {
        bail!("no editor configured");
    }
    let _ = Command::new(parts[0]).args(&parts[1..]).arg(&f).status();
    let check = load_conf(n).and_then(|c| validate_conf(&c, n, false));
    if let Err(e) = check {
        eprintln!("{}: {}", NAME, e);
        spew(&f, &bak)?;
        bail!("invalid config, changes reverted");
    }
    println!(
        "saved{}",
        if pid_of(n).is_some() {
            format!(" (restart {} to apply)", n)
        } else {
            String::new()
        }
    );
    Ok(())
}

fn cmd_push(a: &[String]) -> Res<()> {
    let n = name_arg(a)?;
    let (src, dst) = match (a.get(1), a.get(2)) {
        (Some(s), Some(d)) => (s.as_str(), d.as_str()),
        _ => usage(),
    };
    load_conf(n)?;
    copy_in(n, Path::new(src), dst)?;
    println!(
        "pushed {} -> {}:{}  (owned by jail root; readable by all users if mode allows)",
        src, n, dst
    );
    Ok(())
}

fn cmd_template(a: &[String]) -> Res<()> {
    match (a.get(0).map(|s| s.as_str()), a.get(1)) {
        (Some("check"), Some(f)) => {
            load_template(f)?;
            println!("template ok: {}", f);
            Ok(())
        }
        _ => usage(),
    }
}

// ---------- volumes ----------
fn cmd_volumes() -> Res<()> {
    println!(
        "{:<14} {:<14} {:<9} {:<8} {}",
        "JAIL", "VOLUME", "STATE", "SIZE", "HOST-PATH"
    );
    let vroot = base().join("volumes");
    let mut jails_dirs: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(&vroot) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.starts_with('.') {
                jails_dirs.push(name);
            }
        }
    }
    jails_dirs.sort();
    for j in jails_dirs {
        let mut vols: Vec<String> = Vec::new();
        if let Ok(rd) = fs::read_dir(vroot.join(&j)) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if !name.starts_with('.') {
                    vols.push(name);
                }
            }
        }
        vols.sort();
        for v in vols {
            let path = vroot.join(&j).join(&v);
            let out = capture(&sv!["du", "-sh", p2s(&path)]);
            let size = out.split_whitespace().next().unwrap_or("?").to_string();
            let mut state = "orphan";
            if jdir(&j).join("jail.conf").is_file() {
                state = "unused";
                if let Ok(c) = load_conf(&j) {
                    if c.volumes
                        .iter()
                        .any(|m| m.split(':').next().unwrap_or("") == v)
                    {
                        state = "attached";
                    }
                }
            }
            println!(
                "{:<14} {:<14} {:<9} {:<8} {}",
                j,
                v,
                state,
                size,
                path.display()
            );
        }
    }
    Ok(())
}

fn cmd_volume(a: &[String]) -> Res<()> {
    if a.get(0).map(|s| s.as_str()) != Some("rm") {
        usage();
    }
    let (n, v) = match (a.get(1), a.get(2)) {
        (Some(n), Some(v)) => (n.as_str(), v.as_str()),
        _ => usage(),
    };
    valid_name(n)?;
    check_vol(v, "/x").map_err(|_| Error("bad volume name".to_string()))?;
    if jdir(n).join("jail.conf").is_file() && pid_of(n).is_some() {
        bail!("stop {} first", n);
    }
    let p = vdir(n).join(v);
    if !p.is_dir() {
        bail!("no such volume: {}/{}", n, v);
    }
    remove_tree(&p);
    println!("removed volume {}/{}", n, v);
    Ok(())
}

// ---------- firewall ----------
fn cmd_firewall(a: &[String]) -> Res<()> {
    let sub = a.get(0).map(|s| s.as_str()).unwrap_or("sync");
    match sub {
        "show" => {
            let _ = Command::new("iptables").args(["-w", "-S", FW_FWD]).status();
            let _ = Command::new("iptables").args(["-w", "-S", FW_IN]).status();
            Ok(())
        }
        "sync" => {
            net::setup_bridge()?;
            net::firewall_sync(None)?;
            println!("firewall synced");
            Ok(())
        }
        _ => usage(),
    }
}

// ---------- information ----------
fn drift(c: &Conf) -> String {
    if c.template.is_empty() {
        return "none".to_string();
    }
    match fs::read(&c.template) {
        Err(_) => "template file missing".to_string(),
        Ok(b) => {
            if sha256_hex(&b) == c.template_hash {
                "in sync".to_string()
            } else {
                "template changed since build (run: rebuild)".to_string()
            }
        }
    }
}

fn cmd_info(a: &[String]) -> Res<()> {
    let n = name_arg(a)?;
    let c = load_conf(n)?;
    for k in SCALAR_KEYS {
        println!("{} = {}", k, c.get(k));
    }
    for e in &c.env {
        println!("env = {}", e);
    }
    for m in &c.volumes {
        let (v, p) = m.split_once(':').unwrap_or((m.as_str(), ""));
        println!("volume = {}  <-  {}/{}", p, vdir(n).display(), v);
    }
    for t in &c.tmpfs {
        println!("tmpfs = {}", t);
    }
    println!(
        "template = {}",
        if c.template.is_empty() {
            "-"
        } else {
            c.template.as_str()
        }
    );
    println!("template state = {}", drift(&c));
    match pid_of(n) {
        Some(p) => println!("pid = {}", p),
        None => println!("pid = not running"),
    }
    Ok(())
}

fn cmd_diff(a: &[String]) -> Res<()> {
    let n = name_arg(a)?;
    let c = load_conf(n)?;
    if c.template.is_empty() {
        bail!("{} was not created from a template", n);
    }
    let t = load_template(&c.template)?.conf;
    let mut any = false;
    for k in SCALAR_KEYS.iter().filter(|k| **k != "ip") {
        let (j, tt) = (c.get(k), t.get(k));
        if j != tt {
            println!("{}:\n  jail:     {}\n  template: {}", k, j, tt);
            any = true;
        }
    }
    let lists: [(&str, &Vec<String>, &Vec<String>); 3] = [
        ("env", &c.env, &t.env),
        ("volumes", &c.volumes, &t.volumes),
        ("tmpfs", &c.tmpfs, &t.tmpfs),
    ];
    for (name, j, tt) in lists {
        let (js, ts) = (j.join(" "), tt.join(" "));
        if js != ts {
            println!("{} differs\n  jail:     {}\n  template: {}", name, js, ts);
            any = true;
        }
    }
    if !any {
        println!("jail settings match the template");
    }
    println!("template state: {}", drift(&c));
    Ok(())
}

fn cmd_list() -> Res<()> {
    println!(
        "{:<14} {:<6} {:<16} {:<14} {:<8} {:<8} {:<4} {:<3} {:<8} {:<5} {:<4} {}",
        "NAME",
        "STATE",
        "HEALTH",
        "IP",
        "USER",
        "MEM",
        "LAN",
        "RO",
        "SECCOMP",
        "BOOT",
        "VOL",
        "FORWARD"
    );
    for n in jails() {
        let c = match load_conf(&n) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let health = slurp(jdir(&n).join("health"))
            .and_then(|t| t.lines().next().map(|l| l.to_string()))
            .filter(|l| !l.is_empty())
            .unwrap_or_else(|| "-".to_string());
        println!(
            "{:<14} {:<6} {:<16} {:<14} {:<8} {:<8} {:<4} {:<3} {:<8} {:<5} {:<4} {}",
            n,
            if pid_of(&n).is_some() { "up" } else { "down" },
            health,
            c.ip,
            c.user,
            c.mem,
            c.lan,
            c.readonly,
            c.seccomp,
            if c.autostart == "1" { "yes" } else { "no" },
            c.volumes.len(),
            c.forward
        );
    }
    Ok(())
}

fn cmd_logs(a: &[String]) -> Res<()> {
    let n = name_arg(a)?;
    load_conf(n)?;
    let text = slurp(jdir(n).join("jail.log")).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    let from = if lines.len() > 50 {
        lines.len() - 50
    } else {
        0
    };
    for l in &lines[from..] {
        println!("{}", l);
    }
    Ok(())
}

fn cmd_health(a: &[String]) -> Res<()> {
    let n = name_arg(a)?;
    let c = load_conf(n)?;
    if pid_of(n).is_none() {
        bail!("{} is not running", n);
    }
    if c.health.is_empty() {
        bail!("{} has no health check configured", n);
    }
    let ok = supervisor::check_health(n, &c);
    println!("{}", if ok { "healthy" } else { "unhealthy" });
    exit(if ok { 0 } else { 1 });
}

// ---------- boot / install / doctor ----------
fn cmd_boot() -> Res<()> {
    for n in jails() {
        let autostart = load_conf(&n).map(|c| c.autostart == "1").unwrap_or(false);
        if autostart && pid_of(&n).is_none() {
            if let Err(e) = start(&n, false) {
                eprintln!("{}: {}: {}", NAME, n, e);
            }
        }
    }
    Ok(())
}

fn cmd_shutdown() -> Res<()> {
    for n in jails() {
        if pid_of(&n).is_some() {
            if let Err(e) = stop(&n, false) {
                eprintln!("{}: {}: {}", NAME, n, e);
            }
        }
    }
    Ok(())
}

fn cmd_install() -> Res<()> {
    let me = std::env::current_exe()?;
    let target = PathBuf::from(format!("/usr/local/bin/{}", NAME));
    let same = match (fs::canonicalize(&me), fs::canonicalize(&target)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if !same {
        run_ok(&sv!["install", "-m", "0755", p2s(&me), p2s(&target)])?;
    }
    if Path::new("/run/systemd/system").is_dir() {
        spew(
            format!("/etc/systemd/system/{}.service", NAME),
            &format!(
                "[Unit]\nDescription={name} jails\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStartPre=/usr/local/bin/{name} boot\nExecStart=/usr/local/bin/{name} supervise\nExecStop=/usr/local/bin/{name} shutdown\n\n[Install]\nWantedBy=multi-user.target\n",
                name = NAME
            ),
        )?;
        run_ok(&sv!["systemctl", "daemon-reload"])?;
        run_ok(&sv!["systemctl", "enable", format!("{}.service", NAME)])?;
    } else {
        let path = format!("/etc/init.d/{}", NAME);
        spew(
            &path,
            &format!(
                "#!/sbin/openrc-run\ndescription=\"{name} jails\"\ncommand=/usr/local/bin/{name}\ncommand_args=\"supervise\"\ncommand_background=true\npidfile=/run/{name}.pid\ndepend() {{ need net; }}\nstart_pre() {{ /usr/local/bin/{name} boot; }}\nstop_post() {{ /usr/local/bin/{name} shutdown; }}\n",
                name = NAME
            ),
        )?;
        chmod(Path::new(&path), 0o755);
        run_ok(&sv!["rc-update", "add", NAME, "default"])?;
    }
    println!("installed /usr/local/bin/{} and boot service", NAME);
    Ok(())
}

fn parse_version(s: &str) -> Option<(u32, u32)> {
    for tok in s.split_whitespace() {
        let mut it = tok.split('.');
        if let (Some(a), Some(b)) = (it.next(), it.next()) {
            if let (Ok(a), Ok(b)) = (a.parse::<u32>(), b.parse::<u32>()) {
                return Some((a, b));
            }
        }
    }
    None
}

fn cmd_doctor() -> Res<()> {
    let mut bad = 0;
    for b in [
        "ip",
        "iptables",
        "iptables-restore",
        "unshare",
        "nsenter",
        "setpriv",
        "tar",
        "pgrep",
        "chown",
        "cp",
        "du",
        "timeout",
    ] {
        let ok = which(b).is_some();
        if !ok {
            bad += 1;
        }
        println!("{:<14} {}", b, if ok { "ok" } else { "MISSING" });
    }
    println!(
        "{:<14} {}",
        "curl/wget",
        if which("curl").is_some() || which("wget").is_some() {
            "ok"
        } else {
            "MISSING"
        }
    );
    let uv = capture(&sv!["unshare", "--version"]);
    match parse_version(&uv) {
        Some((a, b)) => println!(
            "{:<14} {}",
            "util-linux",
            if (a, b) >= (2, 38) {
                format!("{}.{} ok", a, b)
            } else {
                format!("{}.{} TOO OLD (need 2.38+)", a, b)
            }
        ),
        None => println!("{:<14} unknown", "util-linux"),
    }
    println!(
        "{:<14} {}",
        "cgroup v2",
        if Path::new(CG).join("cgroup.controllers").is_file() {
            "ok"
        } else {
            "MISSING"
        }
    );
    let arch = machine();
    if seccomp::setpriv_has_seccomp() && seccomp::arch_supported(&arch) {
        println!("{:<14} ok ({})", "seccomp", arch);
    } else {
        println!(
            "{:<14} unavailable (needs setpriv --seccomp-filter and x86_64/aarch64); use seccomp = off",
            "seccomp"
        );
    }
    let _ = silent(&sv!["modprobe", "br_netfilter"]);
    if Path::new("/proc/sys/net/bridge/bridge-nf-call-iptables").exists() {
        println!("{:<14} ok", "br_netfilter");
    } else {
        bad += 1;
        println!(
            "{:<14} MISSING (jail-to-jail rules not enforceable)",
            "br_netfilter"
        );
    }
    exit(if bad > 0 { 1 } else { 0 });
}
