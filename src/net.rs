use crate::config::*;
use crate::util::*;
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

fn with(prefix: Vec<String>, rule: &[String]) -> Vec<String> {
    let mut v = prefix;
    v.extend_from_slice(rule);
    v
}

pub fn ipt_add(table: &str, chain: &str, rule: &[String]) -> Res<()> {
    let chk = with(sv!["iptables", "-w", "-t", table, "-C", chain], rule);
    if silent(&chk) {
        return Ok(());
    }
    run_ok(&with(sv!["iptables", "-w", "-t", table, "-A", chain], rule))
}

pub fn ipt_del(table: &str, chain: &str, rule: &[String]) {
    let _ = silent(&with(sv!["iptables", "-w", "-t", table, "-D", chain], rule));
}

pub fn ipt_first(table: &str, chain: &str, rule: &[String]) -> Res<()> {
    let chk = with(sv!["iptables", "-w", "-t", table, "-C", chain], rule);
    if silent(&chk) {
        return Ok(());
    }
    run_ok(&with(
        sv!["iptables", "-w", "-t", table, "-I", chain, "1"],
        rule,
    ))
}

pub fn setup_bridge() -> Res<()> {
    if !silent(&sv!["ip", "link", "show", BR]) {
        run_ok(&sv!["ip", "link", "add", BR, "type", "bridge"])?;
        run_ok(&sv![
            "ip",
            "addr",
            "add",
            format!("{}.1/24", SUBNET),
            "dev",
            BR
        ])?;
        run_ok(&sv!["ip", "link", "set", BR, "up"])?;
    }
    spew("/proc/sys/net/ipv4/ip_forward", "1\n")?;
    let _ = silent(&sv!["modprobe", "br_netfilter"]);
    if spew("/proc/sys/net/bridge/bridge-nf-call-iptables", "1\n").is_err() {
        eprintln!(
            "{}: br_netfilter unavailable, jail-to-jail rules cannot be enforced",
            NAME
        );
    }
    ipt_add(
        "nat",
        "POSTROUTING",
        &sv![
            "-s",
            format!("{}.0/24", SUBNET),
            "!",
            "-o",
            BR,
            "-j",
            "MASQUERADE"
        ],
    )
}

/// act is "add" or "del".
pub fn forwards(act: &str, c: &Conf) -> Res<()> {
    for pair in c.forward.split(',').filter(|p| !p.is_empty()) {
        let (h, j) = match pair.split_once(':') {
            Some(x) => x,
            None => continue,
        };
        let rule = sv![
            "-p",
            "tcp",
            "--dport",
            h,
            "-j",
            "DNAT",
            "--to-destination",
            format!("{}:{}", c.ip, j)
        ];
        let local_rule = with(sv!["-m", "addrtype", "--dst-type", "LOCAL"], &rule);
        if act == "add" {
            ipt_add("nat", "PREROUTING", &rule)?;
            ipt_add("nat", "OUTPUT", &local_rule)?;
        } else {
            ipt_del("nat", "PREROUTING", &rule);
            ipt_del("nat", "OUTPUT", &local_rule);
        }
    }
    Ok(())
}

/// Rebuild both firewall chains from the running jails (plus one that is
/// about to start, passed as `extra`).
pub fn firewall_sync(extra: Option<(&str, &Conf)>) -> Res<()> {
    let mut run: BTreeMap<String, Conf> = BTreeMap::new();
    for n in jails() {
        if let Ok(c) = load_conf(&n) {
            if pid_of(&n).is_some() {
                run.insert(n.clone(), c);
            }
        }
    }
    if let Some((n, c)) = extra {
        run.insert(n.to_string(), c.clone());
    }
    let subnet = format!("{}.0/24", SUBNET);

    let mut fwd: Vec<Vec<String>> = Vec::new();
    let mut inp: Vec<Vec<String>> = Vec::new();

    fwd.push(sv![
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "-j",
        "ACCEPT"
    ]);
    for (_n, c) in &run {
        for pair in c.forward.split(',').filter(|p| !p.is_empty()) {
            if let Some((_h, j)) = pair.split_once(':') {
                fwd.push(sv![
                    "-d",
                    c.ip,
                    "-p",
                    "tcp",
                    "--dport",
                    j,
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "DNAT",
                    "-j",
                    "ACCEPT"
                ]);
            }
        }
    }
    for ns in host_ns() {
        for proto in ["udp", "tcp"] {
            fwd.push(sv![
                "-s", subnet, "-d", ns, "-p", proto, "--dport", "53", "-j", "ACCEPT"
            ]);
        }
    }
    for (n, c) in &run {
        for l in c.link_list() {
            if &l == n {
                continue;
            }
            let lc: Option<Conf> = match run.get(&l) {
                Some(x) => Some(x.clone()),
                None => load_conf(&l).ok(),
            };
            if let Some(lc) = lc {
                fwd.push(sv!["-s", c.ip, "-d", lc.ip, "-j", "ACCEPT"]);
            }
        }
    }
    fwd.push(sv!["-s", subnet, "-d", subnet, "-j", "DROP"]);
    for (_n, c) in &run {
        if c.lan == "yes" {
            fwd.push(sv!["-s", c.ip, "-j", "ACCEPT"]);
        } else {
            for p in PRIVATE.iter() {
                fwd.push(sv!["-s", c.ip, "-d", *p, "-j", "DROP"]);
            }
        }
    }
    fwd.push(sv!["-i", BR, "-j", "ACCEPT"]);
    fwd.push(sv!["-j", "DROP"]);

    inp.push(sv![
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "-j",
        "ACCEPT"
    ]);
    inp.push(sv!["-p", "icmp", "-j", "ACCEPT"]);
    inp.push(sv!["-j", "DROP"]);

    let mut text = format!("*filter\n:{} - [0:0]\n:{} - [0:0]\n", FW_FWD, FW_IN);
    for r in &fwd {
        text.push_str(&format!("-A {} {}\n", FW_FWD, r.join(" ")));
    }
    for r in &inp {
        text.push_str(&format!("-A {} {}\n", FW_IN, r.join(" ")));
    }
    text.push_str("COMMIT\n");

    let mut child = Command::new("iptables-restore")
        .arg("--noflush")
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| Error(format!("iptables-restore: {}", e)))?;
    {
        let stdin = match child.stdin.as_mut() {
            Some(s) => s,
            None => bail!("iptables-restore: no stdin"),
        };
        stdin.write_all(text.as_bytes())?;
    }
    drop(child.stdin.take());
    let st = child.wait()?;
    if !st.success() {
        bail!("iptables-restore failed");
    }

    for _ in 0..3 {
        let _ = silent(&sv![
            "iptables", "-w", "-D", "FORWARD", "-i", BR, "-j", "ACCEPT"
        ]);
        let _ = silent(&sv![
            "iptables", "-w", "-D", "FORWARD", "-o", BR, "-j", "ACCEPT"
        ]);
    }
    ipt_first("filter", "FORWARD", &sv!["-o", BR, "-j", FW_FWD])?;
    ipt_first("filter", "FORWARD", &sv!["-i", BR, "-j", FW_FWD])?;
    ipt_first("filter", "INPUT", &sv!["-i", BR, "-j", FW_IN])?;
    Ok(())
}
