use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const NAME: &str = "fangelsi";
pub const BR: &str = "fangelsi0";
pub const SUBNET: &str = "10.10.0";
pub const UIDBASE: u32 = 100000;
pub const CG: &str = "/sys/fs/cgroup";
pub const MIRROR: &str = "https://dl-cdn.alpinelinux.org/alpine";
pub const FW_FWD: &str = "FANGELSI-FWD";
pub const FW_IN: &str = "FANGELSI-IN";
pub const PRIVATE: [&str; 5] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
];
pub const DROP: &str = "-sys_module,-sys_rawio,-sys_boot,-sys_time,-sys_ptrace,-mknod,-audit_control,-mac_admin,-mac_override,-sys_pacct,-syslog";

// ---------- errors ----------
#[derive(Debug)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error(e.to_string())
    }
}

pub type Res<T> = Result<T, Error>;

// ---------- libc (std already links it; no crate needed) ----------
extern "C" {
    fn close(fd: i32) -> i32;
    fn getuid() -> u32;
    fn setsid() -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
}

pub fn is_root() -> bool {
    unsafe { getuid() == 0 }
}

pub fn do_setsid() {
    unsafe {
        setsid();
    }
}

pub fn kill_pid(pid: u32, sig: i32) {
    unsafe {
        kill(pid as i32, sig);
    }
}

/// Close every inherited file descriptor above 2, so nothing from the
/// launching process leaks into a jail. Rust's std opens its own files
/// close-on-exec; this handles descriptors that were already open.
pub fn close_stray_fds() {
    let mut fds: Vec<i32> = Vec::new();
    match fs::read_dir("/proc/self/fd") {
        Ok(rd) => {
            for e in rd.flatten() {
                if let Some(n) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) {
                    if n > 2 {
                        fds.push(n);
                    }
                }
            }
        }
        Err(_) => return,
    }
    let mut closed = 0;
    for fd in fds {
        if unsafe { close(fd) } == 0 {
            closed += 1;
        }
    }
    if closed > 0 {
        eprintln!("{}: closed {} inherited file descriptor(s)", NAME, closed);
    }
}

// ---------- paths ----------
pub fn base() -> PathBuf {
    match std::env::var("FANGELSI_BASE") {
        Ok(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from("/var/fangelsi"),
    }
}

pub fn jdir(n: &str) -> PathBuf {
    base().join("jails").join(n)
}

pub fn vdir(n: &str) -> PathBuf {
    base().join("volumes").join(n)
}

pub fn p2s(p: &Path) -> String {
    p.to_string_lossy().to_string()
}

// ---------- files ----------
pub fn slurp<P: AsRef<Path>>(p: P) -> Option<String> {
    fs::read(p.as_ref())
        .ok()
        .map(|b| String::from_utf8_lossy(&b).to_string())
}

pub fn spew<P: AsRef<Path>>(p: P, data: &str) -> Res<()> {
    let p = p.as_ref();
    fs::write(p, data).map_err(|e| Error(format!("write {}: {}", p.display(), e)))
}

pub fn append<P: AsRef<Path>>(p: P, data: &str) -> Res<()> {
    let p = p.as_ref();
    let mut f = OpenOptions::new()
        .append(true)
        .create(true)
        .open(p)
        .map_err(|e| Error(format!("append {}: {}", p.display(), e)))?;
    f.write_all(data.as_bytes())?;
    Ok(())
}

/// Like `mkdir -p`; returns the directories that were actually created.
pub fn make_path<P: AsRef<Path>>(p: P) -> Res<Vec<PathBuf>> {
    let p = p.as_ref();
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut cur: Option<&Path> = Some(p);
    while let Some(c) = cur {
        if c.as_os_str().is_empty() || c.exists() {
            break;
        }
        missing.push(c.to_path_buf());
        cur = c.parent();
    }
    missing.reverse();
    for d in &missing {
        if let Err(e) = fs::create_dir(d) {
            if !d.is_dir() {
                return Err(Error(format!("mkdir {}: {}", d.display(), e)));
            }
        }
    }
    Ok(missing)
}

pub fn remove_tree<P: AsRef<Path>>(p: P) {
    let _ = fs::remove_dir_all(p.as_ref());
}

pub fn chown_path(p: &Path, uid: u32, gid: u32) {
    let _ = std::os::unix::fs::chown(p, Some(uid), Some(gid));
}

pub fn lchown_path(p: &Path, uid: u32, gid: u32) {
    let _ = std::os::unix::fs::lchown(p, Some(uid), Some(gid));
}

pub fn chmod(p: &Path, mode: u32) {
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(mode));
}

// ---------- processes ----------
pub fn run_ok(args: &[String]) -> Res<()> {
    let st = Command::new(&args[0]).args(&args[1..]).status();
    match st {
        Ok(s) if s.success() => Ok(()),
        _ => Err(Error(format!("command failed: {}", args.join(" ")))),
    }
}

pub fn silent(args: &[String]) -> bool {
    Command::new(&args[0])
        .args(&args[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn capture(args: &[String]) -> String {
    match Command::new(&args[0])
        .args(&args[1..])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => String::new(),
    }
}

pub fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var("PATH").unwrap_or_default();
    for d in path.split(':') {
        let p = Path::new(d).join(name);
        if let Ok(m) = fs::metadata(&p) {
            if m.is_file() && m.permissions().mode() & 0o111 != 0 {
                return Some(p);
            }
        }
    }
    None
}

pub fn machine() -> String {
    capture(&sv!["uname", "-m"]).trim().to_string()
}

pub fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn sleep_ms(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

// ---------- names ----------
pub fn is_valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 31 {
        return false;
    }
    if !b[0].is_ascii_lowercase() {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

pub fn valid_name(s: &str) -> Res<()> {
    if is_valid_name(s) {
        Ok(())
    } else {
        Err(Error(
            "invalid name (a-z, 0-9, '-', max 31 chars)".to_string(),
        ))
    }
}

// ---------- host DNS ----------
pub fn host_ns() -> Vec<String> {
    for f in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        if let Some(t) = slurp(f) {
            let ns: Vec<String> = t
                .lines()
                .filter_map(|l| {
                    let mut it = l.split_whitespace();
                    if it.next() == Some("nameserver") {
                        it.next().map(|s| s.to_string())
                    } else {
                        None
                    }
                })
                .filter(|s| s.parse::<std::net::Ipv4Addr>().is_ok() && !s.starts_with("127."))
                .collect();
            if !ns.is_empty() {
                return ns;
            }
        }
    }
    vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()]
}

pub fn host_dns() -> String {
    host_ns()
        .iter()
        .map(|n| format!("nameserver {}\n", n))
        .collect::<Vec<String>>()
        .join("")
}

// ---------- state ----------
pub fn pid_of(n: &str) -> Option<u32> {
    let t = slurp(jdir(n).join("pid"))?;
    let p: u32 = t.trim().parse().ok()?;
    if Path::new(&format!("/proc/{}", p)).is_dir() {
        Some(p)
    } else {
        None
    }
}

// ---------- cgroups ----------
pub fn cg_write(path: &str, v: &str) {
    if let Ok(mut h) = OpenOptions::new().write(true).open(path) {
        if h.write_all(v.as_bytes()).is_err() {
            eprintln!("{}: cannot set {}", NAME, path);
        }
    }
}

pub fn cg_path(n: &str) -> String {
    format!("{}/{}-{}", CG, NAME, n)
}

pub fn cg_add(n: &str, pid: u32) {
    cg_write(&format!("{}/cgroup.procs", cg_path(n)), &pid.to_string());
}
