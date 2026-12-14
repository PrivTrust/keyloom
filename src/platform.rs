// The only application unsafe is contained in this OS-hardening module.
// The setrlimit pointer refers to a live, correctly typed local value.
// Seccomp pointers are scoped to installation; other hardening arguments are scalars.
// Every protection-installation failure prevents startup.
#[cfg(target_os = "linux")]
pub fn harden() -> std::io::Result<()> {
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0
            || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
            || libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
pub fn harden() -> std::io::Result<()> {
    Err(std::io::Error::other(
        "production memory protections require Linux",
    ))
}

/// Restrict permissions before opening database, journal, or socket files.
pub fn restrict_umask() {
    // SAFETY: umask accepts a scalar mask; called before starting application threads.
    unsafe {
        libc::umask(0o077);
    }
}

/// Install before creating runtime threads. TSYNC also covers any existing threads;
/// future threads inherit the filter. Unsupported production architectures fail closed.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn confine_execution() -> std::io::Result<()> {
    const ALLOW: u32 = 0x7fff0000;
    const DENY: u32 = 0x00050000 | libc::EPERM as u32;
    const KILL: u32 = 0x80000000;
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000003e;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc00000b7;
    fn ins(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }
    // seccomp_data offsets: nr=0, arch=4, args[0]=16 (little endian).
    let mut f = vec![
        ins(0x20, 0, 0, 4),
        ins(0x15, 1, 0, ARCH),
        ins(0x06, 0, 0, KILL),
        ins(0x20, 0, 0, 0),
    ];
    #[cfg(target_arch = "x86_64")]
    f.extend([ins(0x45, 0, 1, 0x40000000), ins(0x06, 0, 0, KILL)]);
    let mut denied = vec![libc::SYS_execve, libc::SYS_execveat];
    #[cfg(target_arch = "x86_64")]
    denied.extend([libc::SYS_fork, libc::SYS_vfork]);
    for nr in denied.drain(..) {
        f.extend([ins(0x15, 0, 1, nr as u32), ins(0x06, 0, 0, DENY)]);
    }
    // clone3's pointed-to flags cannot be inspected by classic BPF. ENOSYS
    // lets libc fall back to clone, whose scalar flags we can constrain.
    f.extend([
        ins(0x15, 0, 1, libc::SYS_clone3 as u32),
        ins(0x06, 0, 0, 0x00050000 | libc::ENOSYS as u32),
        ins(0x15, 1, 0, libc::SYS_clone as u32),
        ins(0x06, 0, 0, ALLOW),
    ]);
    let required = (libc::CLONE_VM | libc::CLONE_SIGHAND | libc::CLONE_THREAD) as u32;
    let allowed = required
        | (libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SYSVSEM
            | libc::CLONE_SETTLS
            | libc::CLONE_PARENT_SETTID
            | libc::CLONE_CHILD_SETTID
            | libc::CLONE_CHILD_CLEARTID
            // musl still supplies this obsolete, kernel-ignored pthread flag.
            | libc::CLONE_DETACHED) as u32;
    f.extend([
        ins(0x20, 0, 0, 20), // reject high flag bits
        ins(0x15, 1, 0, 0),
        ins(0x06, 0, 0, DENY),
        ins(0x20, 0, 0, 16),
        ins(0x54, 0, 0, required),
        ins(0x15, 1, 0, required),
        ins(0x06, 0, 0, DENY),
        ins(0x20, 0, 0, 16),
        ins(0x54, 0, 0, !allowed),
        ins(0x15, 1, 0, 0),
        ins(0x06, 0, 0, DENY),
        ins(0x06, 0, 0, ALLOW),
    ]);
    let program = libc::sock_fprog {
        len: f.len() as u16,
        filter: f.as_mut_ptr(),
    };
    // SAFETY: program and its filter remain live throughout the syscall. No
    // pointers are retained. TSYNC failure (including a positive TID) is fatal.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let result = libc::syscall(libc::SYS_seccomp, 1, 1, &program);
        if result != 0 {
            return Err(if result < 0 {
                std::io::Error::last_os_error()
            } else {
                std::io::Error::other("seccomp thread synchronization failed")
            });
        }
    }
    Ok(())
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub fn confine_execution() -> std::io::Result<()> {
    Err(std::io::Error::other(
        "execution confinement requires Linux arm64 or x86-64",
    ))
}
