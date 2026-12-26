use crate::sha256::sha256_hex;
use crate::util::*;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

pub const JAIL_KEYS: &[&str] = &[
    "mem",
    "pids",
    "cpu",
    "forward",
    "autostart",
    "links",
    "lan",
    "readonly",
    "seccomp",
];
pub const RUN_KEYS: &[&str] = &[
    "cmd",
    "workdir",
    "env",
    "user",
    "uid",
    "restart",
    "restart_max",
    "health",
    "health_interval",
    "health_retries",
    "health_start",
];
pub const BUILD_KEYS: &[&str] = &["packages", "run", "copy"];

/// Every key that is shown by `info` and compared by `diff`.
pub const SCALAR_KEYS: &[&str] = &[
    "ip",
    "mem",
    "pids",
    "cpu",
    "forward",
    "autostart",
    "links",
    "lan",
    "readonly",
    "seccomp",
    "user",
    "uid",
    "restart",
    "restart_max",
    "health",
    "health_interval",
    "health_retries",
    "health_start",
    "cmd",
    "workdir",
];

#[derive(Clone, Debug)]
pub struct Conf {
    pub ip: String,
    pub mem: String,
    pub pids: String,
    pub cpu: String,
    pub forward: String,
    pub autostart: String,
    pub links: String,
    pub lan: String,
    pub readonly: String,
    pub seccomp: String,
    pub user: String,
    pub uid: String,
    pub restart: String,
    pub restart_max: String,
    pub health: String,
    pub health_interval: String,
    pub health_retries: String,
    pub health_start: String,
    pub cmd: String,
    pub workdir: String,
    pub env: Vec<String>,
    pub volumes: Vec<String>,
    pub tmpfs: Vec<String>,
    pub template: String,
    pub template_hash: String,
}

impl Conf {
    pub fn new() -> Conf {
        Conf {
            ip: String::new(),
            mem: "512M".to_string(),
            pids: "512".to_string(),
            cpu: "50000 100000".to_string(),
            forward: String::new(),
            autostart: "0".to_string(),
            links: String::new(),
            lan: "no".to_string(),
            readonly: "no".to_string(),
            seccomp: "off".to_string(),
            user: "app".to_string(),
            uid: "1000".to_string(),
            restart: "no".to_string(),
            restart_max: "5".to_string(),
            health: String::new(),
            health_interval: "10".to_string(),
            health_retries: "3".to_string(),
            health_start: "5".to_string(),
            cmd: String::new(),
            workdir: String::new(),
            env: Vec::new(),
            volumes: Vec::new(),
            tmpfs: Vec::new(),
            template: String::new(),
            template_hash: String::new(),
        }
    }

    pub fn get(&self, k: &str) -> String {
        match k {
            "ip" => self.ip.clone(),
            "mem" => self.mem.clone(),
            "pids" => self.pids.clone(),
            "cpu" => self.cpu.clone(),
            "forward" => self.forward.clone(),
            "autostart" => self.autostart.clone(),
            "links" => self.links.clone(),
            "lan" => self.lan.clone(),
            "readonly" => self.readonly.clone(),
            "seccomp" => self.seccomp.clone(),
            "user" => self.user.clone(),
            "uid" => self.uid.clone(),
            "restart" => self.restart.clone(),
            "restart_max" => self.restart_max.clone(),
            "health" => self.health.clone(),
            "health_interval" => self.health_interval.clone(),
            "health_retries" => self.health_retries.clone(),
            "health_start" => self.health_start.clone(),
            "cmd" => self.cmd.clone(),
            "workdir" => self.workdir.clone(),
            "template" => self.template.clone(),
            "template_hash" => self.template_hash.clone(),
            _ => String::new(),
        }
    }

    /// Set a scalar key. Returns false for keys that are not scalars.
    pub fn set(&mut self, k: &str, v: &str) -> bool {
        let t = v.to_string();
        match k {
            "ip" => self.ip = t,
            "mem" => self.mem = t,
            "pids" => self.pids = t,
            "cpu" => self.cpu = t,
            "forward" => self.forward = t,
            "autostart" => self.autostart = t,
            "links" => self.links = t,
            "lan" => self.lan = t,
            "readonly" => self.readonly = t,
            "seccomp" => self.seccomp = t,
            "user" => self.user = t,
            "uid" => self.uid = t,
            "restart" => self.restart = t,
            "restart_max" => self.restart_max = t,
            "health" => self.health = t,
            "health_interval" => self.health_interval = t,
            "health_retries" => self.health_retries = t,
            "health_start" => self.health_start = t,
            "cmd" => self.cmd = t,
            "workdir" => self.workdir = t,
            "template" => self.template = t,
            "template_hash" => self.template_hash = t,
            _ => return false,
        }
        true
    }

    pub fn uid_num(&self) -> u32 {
        self.uid.parse::<u32>().unwrap_or(1000)
    }

    pub fn link_list(&self) -> Vec<String> {
        self.links
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    pub fn octet(&self) -> String {
        self.ip.rsplit('.').next().unwrap_or("").to_string()
    }

    /// The host UID that owns the service user's files.
    pub fn service_owner(&self) -> u32 {
        if self.user == "root" {
            UIDBASE
        } else {
            UIDBASE + self.uid_num()
        }
    }
}

// ---------- INI parsing ----------
pub type Secs = Vec<(String, Vec<(String, String)>)>;

fn is_word(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn parse_ini(text: &str, what: &str) -> Res<Secs> {
    let mut secs: Secs = vec![(String::new(), Vec::new())];
    for raw in text.split('\n') {
        let ln = raw.trim();
        if ln.is_empty() || ln.starts_with('#') || ln.starts_with(';') {
            continue;
        }
        if ln.len() > 2 && ln.starts_with('[') && ln.ends_with(']') {
            let name = &ln[1..ln.len() - 1];
            if is_word(name) {
                secs.push((name.to_string(), Vec::new()));
                continue;
            }
        }
        let (k, v) = match ln.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim_start()),
            None => bail!("{}: bad line: {}", what, ln),
        };
        if !is_word(k) {
            bail!("{}: bad line: {}", what, ln);
        }
        let last = secs.len() - 1;
        secs[last].1.push((k.to_string(), v.to_string()));
    }
    Ok(secs)
}

pub fn ini_all(secs: &Secs, section: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (s, kvs) in secs {
        if s == section {
            for kv in kvs {
                out.push(kv.clone());
            }
        }
    }
    out
}

// ---------- value setters ----------
pub fn set_env(c: &mut Conf, kv: &str) -> Res<()> {
    let (k, v) = match kv.split_once('=') {
        Some(x) => x,
        None => bail!("bad env '{}' (use NAME=value)", kv),
    };
    let mut chars = k.chars();
    let ok = match chars.next() {
        Some(f) => {
            (f.is_ascii_alphabetic() || f == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        None => false,
    };
    if !ok {
        bail!("bad env '{}' (use NAME=value)", kv);
    }
    c.env.retain(|e| e.split('=').next().unwrap_or("") != k);
    if !v.is_empty() {
        c.env.push(format!("{}={}", k, v));
    }
    Ok(())
}

pub fn check_vol(name: &str, path: &str) -> Res<()> {
    let nb = name.as_bytes();
    let name_ok = !nb.is_empty()
        && nb.len() <= 41
        && nb[0].is_ascii_alphanumeric()
        && nb
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'.' || *c == b'-');
    if !name_ok {
        bail!("bad volume name '{}'", name);
    }
    let chars_ok = path.starts_with('/')
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '/' || c == '-');
    let comps: Vec<&str> = path.split('/').skip(1).collect();
    let dotdot = comps.iter().any(|c| *c == "..");
    let forbidden = match comps.first() {
        Some(f) => ["proc", "sys", "dev", "tmp"].contains(f),
        None => false,
    };
    if !chars_ok || path == "/" || dotdot || forbidden {
        bail!("bad volume path '{}'", path);
    }
    Ok(())
}

pub fn set_mount(c: &mut Conf, kv: &str) -> Res<()> {
    let (v, p) = match kv.split_once(':') {
        Some(x) => x,
        None => bail!("bad mount '{}' (use NAME:/path)", kv),
    };
    check_vol(v, p)?;
    c.volumes.retain(|m| m.split(':').next().unwrap_or("") != v);
    c.volumes.push(format!("{}:{}", v, p));
    Ok(())
}

pub fn set_tmpfs(c: &mut Conf, kv: &str) -> Res<()> {
    let (p, size) = match kv.split_once(':') {
        Some((p, s)) => (p, s),
        None => (kv, "64m"),
    };
    check_vol("x", p)?;
    let sb = size.as_bytes();
    let size_ok = sb.len() >= 2
        && sb[..sb.len() - 1].iter().all(|c| c.is_ascii_digit())
        && "kKmMgG".contains(sb[sb.len() - 1] as char);
    if !size_ok {
        bail!("bad tmpfs size '{}' (e.g. 64m)", size);
    }
    c.tmpfs.retain(|t| t.split(':').next().unwrap_or("") != p);
    c.tmpfs.push(format!("{}:{}", p, size));
    Ok(())
}

pub fn apply_ini(c: &mut Conf, secs: &Secs, what: &str, allow_ip: bool) -> Res<()> {
    for (s, kvs) in secs {
        for (k, v) in kvs {
            match s.as_str() {
                "jail" => {
                    if k == "ip" && allow_ip {
                        c.ip = v.clone();
                    } else if JAIL_KEYS.contains(&k.as_str()) {
                        c.set(k, v);
                    } else {
                        bail!("{}: unknown or not allowed key '{}' in [jail]", what, k);
                    }
                }
                "run" => {
                    if !RUN_KEYS.contains(&k.as_str()) {
                        bail!("{}: unknown key '{}' in [run]", what, k);
                    }
                    if k == "env" {
                        set_env(c, v)?;
                    } else {
                        c.set(k, v);
                    }
                }
                "volume" => match k.as_str() {
                    "mount" => set_mount(c, v)?,
                    "tmpfs" => set_tmpfs(c, v)?,
                    _ => bail!(
                        "{}: unknown key '{}' in [volume] (use mount or tmpfs)",
                        what,
                        k
                    ),
                },
                "build" => {
                    if !BUILD_KEYS.contains(&k.as_str()) {
                        bail!("{}: unknown key '{}' in [build]", what, k);
                    }
                }
                "" => {
                    if allow_ip && (k == "template" || k == "template_hash") {
                        c.set(k, v);
                    } else {
                        bail!("{}: key '{}' must be inside a [section]", what, k);
                    }
                }
                other => bail!("{}: unknown section [{}]", what, other),
            }
        }
    }
    Ok(())
}

// ---------- jail list / config files ----------
pub fn jails() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(base().join("jails")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            if jdir(&name).join("jail.conf").is_file() {
                out.push(name);
            }
        }
    }
    out.sort();
    out
}

pub fn load_conf(n: &str) -> Res<Conf> {
    let t = match slurp(jdir(n).join("jail.conf")) {
        Some(t) => t,
        None => bail!("no such jail: {}", n),
    };
    let mut c = Conf::new();
    let what = format!("{}/jail.conf", n);
    let secs = parse_ini(&t, &what)?;
    apply_ini(&mut c, &secs, &what, true)?;
    Ok(c)
}

pub fn save_conf(n: &str, c: &Conf) -> Res<()> {
    let mut o = String::new();
    if !c.template.is_empty() {
        o.push_str(&format!(
            "template = {}\ntemplate_hash = {}\n\n",
            c.template, c.template_hash
        ));
    }
    o.push_str("[jail]\n");
    for k in [
        "ip",
        "mem",
        "pids",
        "cpu",
        "forward",
        "autostart",
        "links",
        "lan",
        "readonly",
        "seccomp",
    ] {
        o.push_str(&format!("{} = {}\n", k, c.get(k)));
    }
    o.push_str("\n[run]\n");
    o.push_str(&format!("user = {}\nuid = {}\n", c.user, c.uid));
    o.push_str(&format!(
        "restart = {}\nrestart_max = {}\n",
        c.restart, c.restart_max
    ));
    if !c.health.is_empty() {
        for k in [
            "health",
            "health_interval",
            "health_retries",
            "health_start",
        ] {
            o.push_str(&format!("{} = {}\n", k, c.get(k)));
        }
    }
    if !c.cmd.is_empty() {
        o.push_str(&format!("cmd = {}\n", c.cmd));
    }
    if !c.workdir.is_empty() {
        o.push_str(&format!("workdir = {}\n", c.workdir));
    }
    for e in &c.env {
        o.push_str(&format!("env = {}\n", e));
    }
    if !c.volumes.is_empty() || !c.tmpfs.is_empty() {
        o.push_str("\n[volume]\n");
        for m in &c.volumes {
            o.push_str(&format!("mount = {}\n", m));
        }
        for t in &c.tmpfs {
            o.push_str(&format!("tmpfs = {}\n", t));
        }
    }
    spew(jdir(n).join("jail.conf"), &o)
}

pub fn used_ips(except: &str) -> HashSet<String> {
    let mut u: HashSet<String> = HashSet::new();
    for j in jails() {
        if j == except {
            continue;
        }
        if let Ok(c) = load_conf(&j) {
            u.insert(c.ip);
        }
    }
    u
}

pub fn alloc_ip() -> Res<String> {
    let u = used_ips("");
    for i in 2..=254 {
        let ip = format!("{}.{}", SUBNET, i);
        if !u.contains(&ip) {
            return Ok(ip);
        }
    }
    bail!("no free IP addresses")
}

// ---------- validation ----------
fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())
}

fn valid_port(s: &str) -> bool {
    all_digits(s)
        && s.len() <= 5
        && s.parse::<u32>()
            .map(|p| p >= 1 && p <= 65535)
            .unwrap_or(false)
}

pub fn validate_conf(c: &Conf, n: &str, skip_ip: bool) -> Res<()> {
    if !skip_ip {
        let prefix = format!("{}.", SUBNET);
        let last = c.ip.strip_prefix(prefix.as_str()).unwrap_or("");
        let ok = all_digits(last)
            && last
                .parse::<u32>()
                .map(|x| x >= 2 && x <= 254)
                .unwrap_or(false);
        if !ok {
            bail!("ip must be {}.2 - {}.254", SUBNET, SUBNET);
        }
        if used_ips(n).contains(&c.ip) {
            bail!("ip {} already in use", c.ip);
        }
    }
    let mem_digits = c
        .mem
        .strip_suffix(|ch: char| "KMGkmg".contains(ch))
        .unwrap_or(c.mem.as_str());
    if !(c.mem == "max" || all_digits(mem_digits)) {
        bail!("bad mem (e.g. 512M)");
    }
    if !(c.pids == "max" || all_digits(&c.pids)) {
        bail!("bad pids");
    }
    let cpu_parts: Vec<&str> = c.cpu.split(' ').collect();
    if !(cpu_parts.len() == 2
        && (cpu_parts[0] == "max" || all_digits(cpu_parts[0]))
        && all_digits(cpu_parts[1]))
    {
        bail!("bad cpu (e.g. '50000 100000')");
    }
    if !c.forward.is_empty() {
        for pair in c.forward.split(',') {
            let ok = match pair.split_once(':') {
                Some((h, j)) => valid_port(h) && valid_port(j),
                None => false,
            };
            if !ok {
                bail!("bad forward (e.g. 8080:80,8443:443)");
            }
        }
    }
    if c.autostart != "0" && c.autostart != "1" {
        bail!("autostart must be 0 or 1");
    }
    if c.lan != "yes" && c.lan != "no" {
        bail!("lan must be yes or no");
    }
    if c.readonly != "yes" && c.readonly != "no" {
        bail!("readonly must be yes or no");
    }
    if !["off", "default", "strict"].contains(&c.seccomp.as_str()) {
        bail!("seccomp must be off, default or strict");
    }
    if !c.links.is_empty() && !c.links.split(',').all(|p| is_valid_name(p.trim())) {
        bail!("bad links (comma-separated jail names)");
    }
    let wd_ok = c.workdir.is_empty()
        || (c.workdir.starts_with('/')
            && c.workdir.chars().all(|ch| {
                ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' || ch == '/' || ch == '-'
            }));
    if !wd_ok {
        bail!("workdir must be an absolute path");
    }
    if c.cmd.contains('\n') {
        bail!("cmd must be one line");
    }
    let user_ok = c.user == "root" || {
        let b = c.user.as_bytes();
        !b.is_empty()
            && b.len() <= 31
            && (b[0].is_ascii_lowercase() || b[0] == b'_')
            && b.iter().all(|ch| {
                ch.is_ascii_lowercase() || ch.is_ascii_digit() || *ch == b'_' || *ch == b'-'
            })
    };
    if !user_ok {
        bail!("bad user (use 'root' or a lowercase name)");
    }
    let uid_ok = all_digits(&c.uid)
        && c.uid
            .parse::<u32>()
            .map(|u| u >= 1 && u <= 60000)
            .unwrap_or(false);
    if !uid_ok {
        bail!("uid must be 1-60000");
    }
    if c.restart != "yes" && c.restart != "no" {
        bail!("restart must be yes or no");
    }
    if !all_digits(&c.restart_max) {
        bail!("bad restart_max");
    }
    let health_ok = c.health.is_empty()
        || (c.health.starts_with("tcp:") && valid_port(&c.health[4..]))
        || (c.health.starts_with("cmd:")
            && c.health[4..]
                .chars()
                .next()
                .map(|ch| !ch.is_whitespace())
                .unwrap_or(false));
    if !health_ok {
        bail!("bad health (use tcp:PORT or cmd:COMMAND)");
    }
    for (name, val) in [
        ("health_interval", &c.health_interval),
        ("health_retries", &c.health_retries),
    ] {
        if !(all_digits(val) && val.parse::<u64>().map(|x| x >= 1).unwrap_or(false)) {
            bail!("bad {}", name);
        }
    }
    if !all_digits(&c.health_start) {
        bail!("bad health_start");
    }
    let mut paths: HashSet<String> = HashSet::new();
    for m in &c.volumes {
        let (v, p) = m.split_once(':').unwrap_or((m.as_str(), ""));
        check_vol(v, p)?;
        if !paths.insert(p.to_string()) {
            bail!("two volumes mounted at {}", p);
        }
    }
    for t in &c.tmpfs {
        let p = t.split(':').next().unwrap_or("");
        check_vol("x", p)?;
        if !paths.insert(p.to_string()) {
            bail!("tmpfs and volume both use {}", p);
        }
    }
    Ok(())
}

// ---------- templates ----------
pub struct Template {
    pub conf: Conf,
    pub secs: Secs,
    pub path: String,
    pub hash: String,
    pub dir: PathBuf,
}

pub fn load_template(file: &str) -> Res<Template> {
    let abs = match fs::canonicalize(file) {
        Ok(p) => p,
        Err(_) => bail!("no such template: {}", file),
    };
    let bytes = match fs::read(&abs) {
        Ok(b) => b,
        Err(_) => bail!("cannot read template: {}", file),
    };
    let text = String::from_utf8_lossy(&bytes).to_string();
    let secs = parse_ini(&text, file)?;
    let mut c = Conf::new();
    apply_ini(&mut c, &secs, file, false)?;
    validate_conf(&c, "", true)?;
    let dir = abs
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/"));
    for (k, v) in ini_all(&secs, "build") {
        if k == "copy" {
            let (src, dst) = match v.split_once(':') {
                Some(x) => x,
                None => bail!("{}: copy needs SRC:/absolute/DEST ({})", file, v),
            };
            let dst_ok = dst.starts_with('/') && !dst.split('/').any(|comp| comp == "..");
            if !dst_ok {
                bail!("{}: copy needs SRC:/absolute/DEST ({})", file, v);
            }
            let s = if src.starts_with('/') {
                PathBuf::from(src)
            } else {
                dir.join(src)
            };
            if !s.exists() {
                bail!("{}: copy source not found: {}", file, s.display());
            }
        } else if k == "packages" && v.trim().is_empty() {
            bail!("{}: empty packages line", file);
        }
    }
    Ok(Template {
        conf: c,
        secs,
        path: p2s(&abs),
        hash: sha256_hex(&bytes),
        dir,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ini_roundtrip_basics() {
        let t = "[jail]\nmem = 256M\n\n[run]\ncmd = httpd -f -p 8080\nenv = A=1\n";
        let secs = parse_ini(t, "t").unwrap();
        let mut c = Conf::new();
        apply_ini(&mut c, &secs, "t", false).unwrap();
        assert_eq!(c.mem, "256M");
        assert_eq!(c.cmd, "httpd -f -p 8080");
        assert_eq!(c.env, vec!["A=1".to_string()]);
        validate_conf(&c, "", true).unwrap();
    }

    #[test]
    fn rejects_bad_values() {
        let mut c = Conf::new();
        c.mem = "lots".to_string();
        assert!(validate_conf(&c, "", true).is_err());
        let mut c2 = Conf::new();
        c2.forward = "80:99999".to_string();
        assert!(validate_conf(&c2, "", true).is_err());
    }

    #[test]
    fn volume_paths() {
        assert!(check_vol("data", "/var/lib/app").is_ok());
        assert!(check_vol("data", "/tmp/x").is_err());
        assert!(check_vol("data", "/a/../b").is_err());
        assert!(check_vol("data", "/").is_err());
        assert!(check_vol("-bad", "/x").is_err());
    }
}
