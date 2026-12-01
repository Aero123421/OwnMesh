//! Compact seccomp-BPF denylist for sandboxed commands.
//!
//! The filter validates `seccomp_data.arch` (killing on mismatch and on the
//! x86 x32 ABI), returns `EPERM` for kernel-attack-surface and
//! sandbox-escape syscalls, filters `socket(2)` by [`NetworkPolicy`], and
//! blocks terminal input injection ioctls. Only the low 32 bits of each
//! argument are compared; both supported architectures are little-endian.

use super::NetworkPolicy;
use nix::libc;

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const LD_W_ABS: u16 = 0x20;
const JMP_JEQ_K: u16 = 0x15;
const JMP_JGE_K: u16 = 0x35;
const RET_K: u16 = 0x06;

const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARG0: u32 = 16;
const OFFSET_ARG1: u32 = 24;

pub(crate) const RET_KILL_PROCESS: u32 = 0x8000_0000;
pub(crate) const RET_ALLOW: u32 = 0x7fff_0000;
const RET_ERRNO: u32 = 0x0005_0000;

const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;
const TIOCSTI: u32 = 0x5412;
const TIOCLINUX: u32 = 0x541C;

/// Per-architecture syscall numbers used by the filter.
pub(crate) struct ArchTable {
    pub(crate) audit_arch: u32,
    pub(crate) x32_guard: bool,
    pub(crate) blocked: &'static [(&'static str, u32)],
    pub(crate) socket: u32,
    pub(crate) ioctl: u32,
}

pub(crate) const X86_64: ArchTable = ArchTable {
    audit_arch: AUDIT_ARCH_X86_64,
    x32_guard: true,
    blocked: &[
        ("io_uring_setup", 425),
        ("io_uring_enter", 426),
        ("io_uring_register", 427),
        ("ptrace", 101),
        ("process_vm_readv", 310),
        ("process_vm_writev", 311),
        ("pidfd_getfd", 438),
        ("userfaultfd", 323),
        ("mount", 165),
        ("umount2", 166),
        ("pivot_root", 155),
        ("unshare", 272),
        ("setns", 308),
        ("open_tree", 428),
        ("move_mount", 429),
        ("fsopen", 430),
        ("fsconfig", 431),
        ("fsmount", 432),
        ("fspick", 433),
        ("bpf", 321),
        ("perf_event_open", 298),
        ("keyctl", 250),
        ("add_key", 248),
        ("request_key", 249),
        ("kexec_load", 246),
        ("kexec_file_load", 320),
    ],
    socket: 41,
    ioctl: 16,
};

pub(crate) const AARCH64: ArchTable = ArchTable {
    audit_arch: AUDIT_ARCH_AARCH64,
    x32_guard: false,
    blocked: &[
        ("io_uring_setup", 425),
        ("io_uring_enter", 426),
        ("io_uring_register", 427),
        ("ptrace", 117),
        ("process_vm_readv", 270),
        ("process_vm_writev", 271),
        ("pidfd_getfd", 438),
        ("userfaultfd", 282),
        ("mount", 40),
        ("umount2", 39),
        ("pivot_root", 41),
        ("unshare", 97),
        ("setns", 268),
        ("open_tree", 428),
        ("move_mount", 429),
        ("fsopen", 430),
        ("fsconfig", 431),
        ("fsmount", 432),
        ("fspick", 433),
        ("bpf", 280),
        ("perf_event_open", 241),
        ("keyctl", 219),
        ("add_key", 217),
        ("request_key", 218),
        ("kexec_load", 104),
        ("kexec_file_load", 294),
    ],
    socket: 198,
    ioctl: 29,
};

/// `AUDIT_ARCH_*` of the compiled target; big-endian and other targets have
/// no table, so sandbox launches fail closed there.
const HOST_AUDIT_ARCH: Option<u32> = if cfg!(all(target_arch = "x86_64", target_endian = "little"))
{
    Some(AUDIT_ARCH_X86_64)
} else if cfg!(all(target_arch = "aarch64", target_endian = "little")) {
    Some(AUDIT_ARCH_AARCH64)
} else {
    None
};

/// Syscall table for the compiled architecture, if supported.
#[must_use]
pub(crate) fn host_arch() -> Option<&'static ArchTable> {
    [&X86_64, &AARCH64]
        .into_iter()
        .find(|table| Some(table.audit_arch) == HOST_AUDIT_ARCH)
}

const fn insn(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

const fn errno(code: i32) -> u32 {
    RET_ERRNO | (code.unsigned_abs() & 0xffff)
}

/// Build the BPF program for `arch` and `network`.
#[must_use]
pub(crate) fn build_filter(arch: &ArchTable, network: NetworkPolicy) -> Vec<libc::sock_filter> {
    let mut program = vec![
        insn(LD_W_ABS, 0, 0, OFFSET_ARCH),
        insn(JMP_JEQ_K, 1, 0, arch.audit_arch),
        insn(RET_K, 0, 0, RET_KILL_PROCESS),
        insn(LD_W_ABS, 0, 0, OFFSET_NR),
    ];
    if arch.x32_guard {
        program.push(insn(JMP_JGE_K, 0, 1, X32_SYSCALL_BIT));
        program.push(insn(RET_K, 0, 0, RET_KILL_PROCESS));
    }
    for (_, nr) in arch.blocked {
        program.push(insn(JMP_JEQ_K, 0, 1, *nr));
        program.push(insn(RET_K, 0, 0, errno(libc::EPERM)));
    }
    match network {
        NetworkPolicy::None => {
            program.push(insn(JMP_JEQ_K, 0, 1, arch.socket));
            program.push(insn(RET_K, 0, 0, errno(libc::EACCES)));
        }
        NetworkPolicy::LoopbackProxy { .. } => {
            // TCP reachability is narrowed to the proxy port by Landlock.
            program.extend([
                insn(JMP_JEQ_K, 0, 5, arch.socket),
                insn(LD_W_ABS, 0, 0, OFFSET_ARG0),
                insn(JMP_JEQ_K, 2, 0, AF_INET),
                insn(JMP_JEQ_K, 1, 0, AF_INET6),
                insn(RET_K, 0, 0, errno(libc::EACCES)),
                insn(RET_K, 0, 0, RET_ALLOW),
            ]);
        }
        NetworkPolicy::Unrestricted => {}
    }
    program.extend([
        insn(JMP_JEQ_K, 0, 5, arch.ioctl),
        insn(LD_W_ABS, 0, 0, OFFSET_ARG1),
        insn(JMP_JEQ_K, 2, 0, TIOCSTI),
        insn(JMP_JEQ_K, 1, 0, TIOCLINUX),
        insn(RET_K, 0, 0, RET_ALLOW),
        insn(RET_K, 0, 0, errno(libc::EPERM)),
        insn(RET_K, 0, 0, RET_ALLOW),
    ]);
    program
}

/// Filter for the compiled architecture.
#[must_use]
pub(crate) fn host_filter(network: NetworkPolicy) -> Option<Vec<libc::sock_filter>> {
    host_arch().map(|arch| build_filter(arch, network))
}

/// True when this kernel supports seccomp filters and the arch is supported.
#[must_use]
pub(crate) fn host_seccomp_available() -> bool {
    if host_arch().is_none() {
        return false;
    }
    // SAFETY: PR_GET_SECCOMP takes no pointers and only reports the mode.
    let mode = unsafe {
        libc::prctl(
            libc::PR_GET_SECCOMP,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    mode >= 0
}

/// Load `filter` in the forked child. Async-signal-safe; requires
/// `PR_SET_NO_NEW_PRIVS`, which the Landlock step sets first.
pub(crate) fn load_in_child(filter: &[libc::sock_filter]) -> std::io::Result<()> {
    let program = libc::sock_fprog {
        len: u16::try_from(filter.len())
            .map_err(|_| std::io::Error::from_raw_os_error(libc::E2BIG))?,
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: `program` points at the parent-built filter, which the kernel
    // copies before returning; no memory is retained.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::c_ulong::from(libc::SECCOMP_SET_MODE_FILTER),
            0 as libc::c_ulong,
            std::ptr::addr_of!(program),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal classic-BPF interpreter for the opcodes this builder emits.
    fn run(filter: &[libc::sock_filter], arch: u32, nr: u32, args: [u32; 2]) -> u32 {
        let load = |offset: u32| match offset {
            OFFSET_NR => nr,
            OFFSET_ARCH => arch,
            OFFSET_ARG0 => args[0],
            OFFSET_ARG1 => args[1],
            other => panic!("unexpected load offset {other}"),
        };
        let (mut pc, mut acc) = (0_usize, 0_u32);
        loop {
            let op = filter[pc];
            pc += 1;
            match op.code {
                LD_W_ABS => acc = load(op.k),
                JMP_JEQ_K | JMP_JGE_K => {
                    let taken = if op.code == JMP_JEQ_K {
                        acc == op.k
                    } else {
                        acc >= op.k
                    };
                    pc += usize::from(if taken { op.jt } else { op.jf });
                }
                RET_K => return op.k,
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
    }

    #[test]
    fn host_table_matches_libc_syscall_numbers() {
        #[cfg(target_arch = "x86_64")]
        let (table, expected) = (
            &X86_64,
            [
                libc::SYS_io_uring_setup,
                libc::SYS_ptrace,
                libc::SYS_process_vm_writev,
                libc::SYS_unshare,
                libc::SYS_kexec_file_load,
                libc::SYS_socket,
                libc::SYS_ioctl,
            ],
        );
        #[cfg(target_arch = "aarch64")]
        let (table, expected) = (
            &AARCH64,
            [
                libc::SYS_io_uring_setup,
                libc::SYS_ptrace,
                libc::SYS_process_vm_writev,
                libc::SYS_unshare,
                libc::SYS_kexec_file_load,
                libc::SYS_socket,
                libc::SYS_ioctl,
            ],
        );
        let lookup = |name: &str| {
            table
                .blocked
                .iter()
                .find(|(candidate, _)| *candidate == name)
                .map(|(_, nr)| i64::from(*nr))
                .unwrap()
        };
        let actual = [
            lookup("io_uring_setup"),
            lookup("ptrace"),
            lookup("process_vm_writev"),
            lookup("unshare"),
            lookup("kexec_file_load"),
            i64::from(table.socket),
            i64::from(table.ioctl),
        ];
        assert_eq!(actual, expected.map(i64::from));
    }

    #[test]
    fn filter_kills_foreign_arch_and_x32_and_denies_escape_syscalls() {
        for table in [&X86_64, &AARCH64] {
            let filter = build_filter(table, NetworkPolicy::Unrestricted);
            assert!(filter.len() < 256);
            assert_eq!(run(&filter, 0xdead, 0, [0, 0]), RET_KILL_PROCESS);
            for (name, nr) in table.blocked {
                assert_eq!(
                    run(&filter, table.audit_arch, *nr, [0, 0]),
                    errno(libc::EPERM),
                    "{name} must be denied"
                );
            }
            assert_eq!(run(&filter, table.audit_arch, 0, [0, 0]), RET_ALLOW);
            assert_eq!(
                run(&filter, table.audit_arch, table.socket, [AF_INET, 1]),
                RET_ALLOW
            );
        }
        let filter = build_filter(&X86_64, NetworkPolicy::None);
        assert_eq!(
            run(&filter, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 41, [2, 1]),
            RET_KILL_PROCESS
        );
    }

    #[test]
    fn offline_policy_denies_every_socket_family_with_eacces() {
        let filter = build_filter(&X86_64, NetworkPolicy::None);
        for family in [1, AF_INET, AF_INET6, 16, 17, 40, 31] {
            assert_eq!(
                run(&filter, AUDIT_ARCH_X86_64, X86_64.socket, [family, 1]),
                errno(libc::EACCES)
            );
        }
    }

    #[test]
    fn proxy_policy_allows_only_inet_families() {
        let filter = build_filter(&AARCH64, NetworkPolicy::LoopbackProxy { port: 3128 });
        let socket = |family| run(&filter, AUDIT_ARCH_AARCH64, AARCH64.socket, [family, 1]);
        assert_eq!(socket(AF_INET), RET_ALLOW);
        assert_eq!(socket(AF_INET6), RET_ALLOW);
        for family in [1, 16, 17, 40] {
            assert_eq!(socket(family), errno(libc::EACCES));
        }
    }

    #[test]
    fn terminal_injection_ioctls_are_denied_but_others_pass() {
        let filter = build_filter(&X86_64, NetworkPolicy::None);
        let ioctl = |request| run(&filter, AUDIT_ARCH_X86_64, X86_64.ioctl, [0, request]);
        assert_eq!(ioctl(TIOCSTI), errno(libc::EPERM));
        assert_eq!(ioctl(TIOCLINUX), errno(libc::EPERM));
        assert_eq!(ioctl(0x5401), RET_ALLOW); // TCGETS
    }
}
