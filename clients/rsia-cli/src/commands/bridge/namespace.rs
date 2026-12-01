//! The namespace legs the supervisor owns (spec 139.2 §3.2).
//!
//! The supervisor, not bubblewrap, builds the network namespace: bwrap joins
//! the one it is given, so the sandbox's only egress path is the loopback
//! listener this module's caller binds inside it.

// The workspace denies `unsafe_code`; this module is the one place the
// supervisor must call the kernel directly (namespaces, credentials, ioctl).
#![allow(unsafe_code)]

use std::io;

/// Enter a new user and network namespace and become root inside it.
///
/// The map writes are what make the namespace usable without privilege: the
/// outer uid becomes `0` inside, and `setgroups` must be denied first or the
/// kernel refuses the gid map.
pub(super) fn enter() -> io::Result<()> {
    // Read the credentials before `unshare`: a new user namespace starts with
    // no mapping, so `geteuid`/`getegid` return the overflow id afterward and
    // a map naming it is refused.
    // SAFETY: reading this process's own credentials.
    let euid = unsafe { libc::geteuid() };
    // SAFETY: as above.
    let egid = unsafe { libc::getegid() };
    // SAFETY: `unshare(2)` with the two namespace flags is the documented
    // interface; it touches no memory of ours.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) } != 0 {
        return Err(io::Error::last_os_error());
    }
    write("/proc/self/setgroups", "deny")?;
    write("/proc/self/uid_map", &format!("0 {euid} 1\n"))?;
    write("/proc/self/gid_map", &format!("0 {egid} 1\n"))?;
    // SAFETY: setting the credentials of this process to the mapped root.
    if unsafe { libc::setresgid(0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above.
    if unsafe { libc::setresuid(0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Write one procfs control file.
fn write(path: &str, value: &str) -> io::Result<()> {
    std::fs::write(path, value)
}

/// Bring `lo` up inside the new namespace.
///
/// A fresh network namespace starts with `lo` down, so nothing could connect to
/// the listener until it is up. The ioctl path is used instead of running `ip`:
/// the supervisor must not depend on a tool the sandbox may not have.
pub(super) fn loopback_up() -> io::Result<()> {
    use std::mem::zeroed;

    // SAFETY: the fd, `ifreq` buffer and ioctl requests are the documented
    // Linux interface. The buffer is zeroed and only the name, the address, the
    // netmask and the flags are written; the fd is closed once, below.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut request: libc::ifreq = zeroed();
        for (index, byte) in b"lo\0".iter().enumerate() {
            request.ifr_name[index] = *byte as libc::c_char;
        }
        let mut address: libc::sockaddr_in = zeroed();
        address.sin_family = libc::AF_INET as libc::sa_family_t;
        address.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        request.ifr_ifru.ifru_addr =
            std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(address);
        let mut configure = || -> io::Result<()> {
            if libc::ioctl(fd, libc::SIOCSIFADDR, &mut request) < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut mask: libc::sockaddr_in = zeroed();
            mask.sin_family = libc::AF_INET as libc::sa_family_t;
            mask.sin_addr.s_addr = u32::from_ne_bytes([255, 0, 0, 0]);
            request.ifr_ifru.ifru_netmask =
                std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(mask);
            if libc::ioctl(fd, libc::SIOCSIFNETMASK, &mut request) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(fd, libc::SIOCGIFFLAGS, &mut request) < 0 {
                return Err(io::Error::last_os_error());
            }
            request.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            if libc::ioctl(fd, libc::SIOCSIFFLAGS, &mut request) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        };
        let configured = configure();
        libc::close(fd);
        configured
    }
}
