use crate::util::*;

struct Arch {
    audit: u32,
    x32: bool,
    clone: u32,
    clone3: u32,
    unshare: u32,
    setns: u32,
    deny: Vec<u32>,
}

fn arch_table(m: &str) -> Option<Arch> {
    match m {
        "x86_64" => Some(Arch {
            audit: 0xC000003E,
            x32: true,
            clone: 56,
            clone3: 435,
            unshare: 272,
            setns: 308,
            // kexec_load, kexec_file_load, init_module, finit_module, delete_module, reboot,
            // swapon, swapoff, acct, iopl, ioperm, bpf, perf_event_open, userfaultfd,
            // add_key, request_key, keyctl, open_by_handle_at, lookup_dcookie,
            // settimeofday, clock_settime, clock_adjtime, adjtimex
            deny: vec![
                246, 320, 175, 313, 176, 169, 167, 168, 163, 172, 173, 321, 298, 323, 248, 249,
                250, 304, 212, 164, 227, 305, 159,
            ],
        }),
        "aarch64" => Some(Arch {
            audit: 0xC00000B7,
            x32: false,
            clone: 220,
            clone3: 435,
            unshare: 97,
            setns: 268,
            deny: vec![
                104, 294, 105, 273, 106, 142, 224, 225, 89, 280, 241, 282, 217, 218, 219, 265, 18,
                170, 112, 266, 171,
            ],
        }),
        _ => None,
    }
}

struct Ins {
    op: &'static str,
    k: u32,
    t: Option<&'static str>,
    f: Option<&'static str>,
    label: Option<&'static str>,
}

fn ins(op: &'static str, k: u32) -> Ins {
    Ins {
        op,
        k,
        t: None,
        f: None,
        label: None,
    }
}

fn opcode(op: &str) -> u16 {
    match op {
        "ld" => 0x20,
        "jeq" => 0x15,
        "jge" => 0x35,
        "jset" => 0x45,
        _ => 0x06, // ret
    }
}

/// Builds a classic-BPF seccomp filter (a list of `struct sock_filter`).
/// mode is "default" or "strict".
pub fn seccomp_filter(mode: &str) -> Res<Vec<u8>> {
    let m = machine();
    let a = match arch_table(&m) {
        Some(a) => a,
        None => bail!(
            "seccomp is not supported on {} (supported: aarch64, x86_64)",
            m
        ),
    };
    let mut deny: Vec<u32> = a.deny.clone();
    deny.sort();
    let strict = mode == "strict";
    if strict {
        deny.push(a.unshare);
        deny.push(a.setns);
    }

    let mut p: Vec<Ins> = Vec::new();
    p.push(ins("ld", 4)); // seccomp_data.arch
    p.push(Ins {
        f: Some("kill"),
        ..ins("jeq", a.audit)
    });
    p.push(ins("ld", 0)); // seccomp_data.nr
    if a.x32 {
        p.push(Ins {
            t: Some("deny"),
            ..ins("jge", 0x4000_0000)
        });
    }
    for nr in &deny {
        p.push(Ins {
            t: Some("deny"),
            ..ins("jeq", *nr)
        });
    }
    if strict {
        p.push(Ins {
            t: Some("enosys"),
            ..ins("jeq", a.clone3)
        });
        p.push(Ins {
            t: Some("clonechk"),
            ..ins("jeq", a.clone)
        });
    }
    p.push(ins("ret", 0x7fff_0000)); // allow
    p.push(Ins {
        label: Some("clonechk"),
        ..ins("ld", 16)
    }); // args[0] (clone flags)
    p.push(Ins {
        t: Some("deny"),
        ..ins("jset", 0x7E02_0000)
    }); // any CLONE_NEW* flag
    p.push(ins("ret", 0x7fff_0000)); // allow
    p.push(Ins {
        label: Some("deny"),
        ..ins("ret", 0x0005_0001)
    }); // errno EPERM
    p.push(Ins {
        label: Some("enosys"),
        ..ins("ret", 0x0005_0026)
    }); // errno ENOSYS
    p.push(Ins {
        label: Some("kill"),
        ..ins("ret", 0x8000_0000)
    }); // kill process

    let find = |name: &str| -> Option<usize> { p.iter().position(|i| i.label == Some(name)) };

    let mut out: Vec<u8> = Vec::new();
    for (n, i) in p.iter().enumerate() {
        let mut jt: u8 = 0;
        let mut jf: u8 = 0;
        if let Some(l) = i.t {
            let target = match find(l) {
                Some(x) => x,
                None => bail!("seccomp: unknown label {}", l),
            };
            let off = target as i64 - (n as i64 + 1);
            if off < 0 || off > 255 {
                bail!("seccomp: internal jump error");
            }
            jt = off as u8;
        }
        if let Some(l) = i.f {
            let target = match find(l) {
                Some(x) => x,
                None => bail!("seccomp: unknown label {}", l),
            };
            let off = target as i64 - (n as i64 + 1);
            if off < 0 || off > 255 {
                bail!("seccomp: internal jump error");
            }
            jf = off as u8;
        }
        out.extend_from_slice(&opcode(i.op).to_ne_bytes());
        out.push(jt);
        out.push(jf);
        out.extend_from_slice(&i.k.to_ne_bytes());
    }
    Ok(out)
}

pub fn setpriv_has_seccomp() -> bool {
    capture(&sv!["setpriv", "--help"]).contains("--seccomp-filter")
}

pub fn arch_supported(m: &str) -> bool {
    arch_table(m).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_is_whole_instructions() {
        if arch_table(&machine()).is_some() {
            let d = seccomp_filter("default").unwrap();
            let s = seccomp_filter("strict").unwrap();
            assert_eq!(d.len() % 8, 0);
            assert_eq!(s.len() % 8, 0);
            assert!(s.len() > d.len());
        }
    }
}
