#![cfg(target_os = "linux")]
use std::process::Command;

#[test]
fn execution_confinement() {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "confined_child", "--nocapture"])
        .env("PQC_CONFINEMENT_CHILD", "1")
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn confined_child() {
    if std::env::var_os("PQC_CONFINEMENT_CHILD").is_none() {
        return;
    }
    let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
    let other = gate.clone();
    let existing = std::thread::spawn(move || {
        other.wait();
        assert_eq!(
            Command::new("/bin/true")
                .status()
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPERM)
        );
    });
    pqc_service::platform::confine_execution().unwrap();
    gate.wait();
    existing.join().unwrap();
    std::thread::spawn(|| 42)
        .join()
        .map(|v| assert_eq!(v, 42))
        .unwrap();
    assert_eq!(
        Command::new("/bin/true")
            .status()
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPERM)
    );
    // These calls are rejected before their pointers are accessed or a child is made.
    unsafe {
        for nr in [libc::SYS_execve, libc::SYS_execveat] {
            assert_eq!(libc::syscall(nr, 0, 0, 0, 0, 0), -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
        }
        assert_eq!(
            libc::syscall(libc::SYS_clone, libc::SIGCHLD, 0, 0, 0, 0),
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(libc::syscall(libc::SYS_clone3, 0, 0), -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOSYS)
        );
        #[cfg(target_arch = "x86_64")]
        for nr in [libc::SYS_fork, libc::SYS_vfork] {
            assert_eq!(libc::syscall(nr), -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
        }
    }
}
