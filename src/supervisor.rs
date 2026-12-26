use crate::commands;
use crate::config::*;
use crate::runtime::*;
use crate::util::*;
use std::collections::HashMap;
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// One health probe. `tcp:PORT` is checked from the host, `cmd:COMMAND`
/// runs inside the jail with a 5 second timeout.
pub fn check_health(n: &str, c: &Conf) -> bool {
    let (kind, arg) = match c.health.split_once(':') {
        Some(x) => x,
        None => return false,
    };
    if kind == "tcp" {
        let addr = format!("{}:{}", c.ip, arg);
        return match addr.parse::<SocketAddr>() {
            Ok(sa) => TcpStream::connect_timeout(&sa, Duration::from_secs(3)).is_ok(),
            Err(_) => false,
        };
    }
    let ns = match nsenter_cmd(n, 0, 0) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let mut cmd = sv!["timeout", "5"];
    cmd.extend(ns);
    cmd.extend(sv!["sh", "-c", arg]);
    silent(&cmd)
}

fn restart_jail(n: &str, c: &Conf, why: &str) {
    let d = jdir(n);
    let f = d.join("restarts");
    let t_now = now();
    let mut times: Vec<u64> = slurp(&f)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse::<u64>().ok())
        .filter(|x| t_now.saturating_sub(*x) < 600)
        .collect();
    let max: usize = c.restart_max.parse().unwrap_or(5);
    if times.len() >= max {
        eprintln!(
            "{}: {}: restart limit reached ({} in 10 min), giving up",
            NAME, n, c.restart_max
        );
        let _ = fs::remove_file(d.join("want"));
        let _ = spew(d.join("health"), "gave up\n");
        return;
    }
    times.push(t_now);
    let body: String = times.iter().map(|t| format!("{}\n", t)).collect();
    let _ = spew(&f, &body);
    eprintln!("{}: restarting {} ({})", NAME, n, why);
    let res = commands::stop(n, true).and_then(|_| commands::start(n, true));
    if let Err(e) = res {
        eprintln!("{}: restart of {} failed: {}", NAME, n, e);
    }
}

struct Sup {
    last: HashMap<String, i64>,
    fails: HashMap<String, u32>,
    seen: HashMap<String, u32>,
}

impl Sup {
    fn once(&mut self) {
        for n in jails() {
            let c = match load_conf(&n) {
                Ok(c) => c,
                Err(_) => continue,
            };
            let d = jdir(&n);
            if !d.join("want").exists() {
                continue;
            }
            let pid = match pid_of(&n) {
                Some(p) => p,
                None => {
                    if c.restart == "yes" {
                        restart_jail(&n, &c, "not running");
                    }
                    continue;
                }
            };
            if c.health.is_empty() {
                continue;
            }
            let interval: i64 = c.health_interval.parse().unwrap_or(10);
            let grace: i64 = c.health_start.parse().unwrap_or(5);
            let retries: u32 = c.health_retries.parse().unwrap_or(3);
            let t = now() as i64;

            if self.seen.get(&n).copied().unwrap_or(0) != pid {
                self.seen.insert(n.clone(), pid);
                self.fails.insert(n.clone(), 0);
                self.last.insert(n.clone(), t + grace - interval);
            }
            let last = self.last.get(&n).copied().unwrap_or(0);
            if last + interval > t {
                continue;
            }
            self.last.insert(n.clone(), t);

            if check_health(&n, &c) {
                self.fails.insert(n.clone(), 0);
                let _ = spew(d.join("health"), "healthy\n");
            } else {
                let f = self.fails.get(&n).copied().unwrap_or(0) + 1;
                self.fails.insert(n.clone(), f);
                let _ = spew(
                    d.join("health"),
                    &format!("unhealthy ({}/{})\n", f, retries),
                );
                if f >= retries && c.restart == "yes" {
                    restart_jail(&n, &c, "health check failed");
                }
            }
        }
    }
}

pub fn run() -> Res<()> {
    println!("supervising jails");
    let mut s = Sup {
        last: HashMap::new(),
        fails: HashMap::new(),
        seen: HashMap::new(),
    };
    loop {
        reap_children();
        s.once();
        sleep_ms(2000);
    }
}
