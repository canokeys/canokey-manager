use super::{Agent, CliResult};
use nix::poll::{poll, PollFd, PollFlags};
use nix::sys::socket::{recv, MsgFlags};
use nix::unistd::Uid;
use std::fs::{self, Permissions};
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitCode};
use std::sync::{atomic::Ordering, Arc};
use std::time::{Duration, Instant};

pub(super) struct BoundSocket {
    pub listener: UnixListener,
    owned: Option<(PathBuf, (u64, u64))>,
}

impl BoundSocket {
    pub fn bind(path: &Path) -> CliResult<Self> {
        let path = std::path::absolute(path)?;
        let parent = path.parent().ok_or("missing socket directory")?;
        let dir = fs::symlink_metadata(parent)?;
        if !dir.is_dir() || dir.uid() != Uid::effective().as_raw() || dir.mode() & 0o077 != 0 {
            return Err("use a private socket directory owned by you (mode 0700)".into());
        }
        // bind fails on existing paths, including symlinks and stale sockets.
        let listener = UnixListener::bind(&path)?;
        let meta = fs::symlink_metadata(&path)?;
        let socket = Self {
            listener,
            owned: Some((path.clone(), (meta.dev(), meta.ino()))),
        };
        fs::set_permissions(&path, Permissions::from_mode(0o600))?;
        Ok(socket)
    }

    pub fn activated() -> CliResult<Self> {
        use nix::fcntl::{fcntl, FcntlArg, FdFlag};
        use nix::sys::socket::{getsockopt, sockopt::SockType, SockType::Stream};
        use std::os::fd::FromRawFd;
        let fd = activation_fd()?;
        // SAFETY: the manager passed one open descriptor for this process.
        // activation_fd transfers it exactly once. No child inherits it.
        let listener = unsafe { UnixListener::from_raw_fd(fd) };
        fcntl(&listener, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
        // macOS returns ENOPROTOOPT for SO_ACCEPTCONN on launchd sockets.
        #[cfg(target_os = "linux")]
        if !getsockopt(&listener, nix::sys::socket::sockopt::AcceptConn)? {
            return Err("systemd socket is not listening".into());
        }
        if getsockopt(&listener, SockType)? != Stream
            || listener.local_addr()?.as_pathname().is_none()
        {
            return Err("activation requires a listening Unix stream socket".into());
        }
        Ok(Self {
            listener,
            owned: None,
        })
    }
}

#[cfg(target_os = "linux")]
fn activation_fd() -> CliResult<i32> {
    if std::env::var("LISTEN_PID").ok().as_deref() != Some(&std::process::id().to_string())
        || std::env::var("LISTEN_FDS").as_deref() != Ok("1")
    {
        return Err("expected one systemd socket for this process".into());
    }
    // SAFETY: F_GETFD checks that fd 3 exists before taking ownership.
    if unsafe { nix::libc::fcntl(3, nix::libc::F_GETFD) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    std::env::remove_var("LISTEN_PID");
    std::env::remove_var("LISTEN_FDS");
    std::env::remove_var("LISTEN_FDNAMES");
    Ok(3)
}

#[cfg(target_os = "macos")]
fn activation_fd() -> CliResult<i32> {
    use nix::libc;
    extern "C" {
        fn launch_activate_socket(
            name: *const libc::c_char,
            fds: *mut *mut i32,
            count: *mut usize,
        ) -> i32;
    }
    let mut fds = std::ptr::null_mut();
    let mut count = 0;
    // SAFETY: launchd allocates an array of count descriptors on success.
    // The caller must free the array and close any unused descriptors.
    unsafe {
        let err = launch_activate_socket(c"Agent".as_ptr(), &mut fds, &mut count);
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err).into());
        }
        if count != 1 || fds.is_null() {
            if !fds.is_null() {
                for i in 0..count {
                    libc::close(*fds.add(i));
                }
                libc::free(fds.cast());
            }
            return Err("expected one launchd Agent socket".into());
        }
        let fd = *fds;
        libc::free(fds.cast());
        Ok(fd)
    }
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        let Some((path, id)) = &self.owned else {
            return;
        };
        if let Ok(meta) = fs::symlink_metadata(path) {
            if (meta.dev(), meta.ino()) == *id {
                let _ = fs::remove_file(path);
            }
        }
    }
}

fn same_user(stream: &UnixStream) -> nix::Result<bool> {
    #[cfg(target_os = "macos")]
    let uid = nix::unistd::getpeereid(stream)?.0.as_raw();
    #[cfg(target_os = "linux")]
    let uid =
        nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerCredentials)?.uid();
    Ok(uid == Uid::effective().as_raw())
}

pub(super) fn connected(stream: &UnixStream) -> bool {
    match recv(
        stream.as_raw_fd(),
        &mut [0],
        MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT,
    ) {
        Ok(n) => n != 0,
        Err(err) => err == nix::errno::Errno::EAGAIN,
    }
}

// Only the accept loop owns a reference while idle. Active requests and
// connected clients keep the worker alive, even across a long PIN prompt.
pub(super) fn serve(
    listener: &UnixListener,
    agent: &Arc<Agent>,
    mut child: Option<&mut Child>,
    idle_timeout: Duration,
) -> CliResult<ExitCode> {
    listener.set_nonblocking(true)?;
    let mut fds = [PollFd::new(listener.as_fd(), PollFlags::POLLIN)];
    let mut idle_since = Instant::now();
    while agent.stop.load(Ordering::Relaxed) == 0 {
        if let Some(child) = child.as_mut() {
            if let Some(status) = child.try_wait()? {
                let code = status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(1));
                return Ok(ExitCode::from(code as u8));
            }
        }
        match poll(&mut fds, 200u16) {
            Ok(0) => {
                if Arc::strong_count(agent) > 1 {
                    idle_since = Instant::now();
                } else if !idle_timeout.is_zero() && idle_since.elapsed() >= idle_timeout {
                    return Ok(ExitCode::SUCCESS);
                }
                continue;
            }
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let (stream, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(e) => return Err(e.into()),
        };
        // Each connection owns one reference. Bound idle clients and allocations.
        if Arc::strong_count(agent) > 16 || !same_user(&stream).unwrap_or(false) {
            continue;
        }
        idle_since = Instant::now();
        configure_client(&stream)?;
        let agent = agent.clone();
        std::thread::Builder::new().spawn(move || agent.handle(stream))?;
    }
    Ok(if child.is_some() {
        ExitCode::from(128 + agent.stop.load(Ordering::Relaxed) as u8)
    } else {
        ExitCode::SUCCESS
    })
}

fn configure_client(stream: &UnixStream) -> io::Result<()> {
    // BSD sockets inherit O_NONBLOCK from the listener. The frame reader
    // must wait for the rest of a fragmented or delayed request.
    stream.set_nonblocking(false)?;
    let timeout = Some(Duration::from_secs(60));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::fcntl::{fcntl, FcntlArg, OFlag};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    #[test]
    fn delayed_frames_wait_and_cleanup_preserves_a_replacement() {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let path = dir.path().join("agent");
        let socket = BoundSocket::bind(&path).unwrap();
        assert!(BoundSocket::bind(&path).is_err());
        socket.listener.set_nonblocking(true).unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        let (server, _) = socket.listener.accept().unwrap();
        assert!(same_user(&server).unwrap());
        configure_client(&server).unwrap();
        // Check blocking mode without depending on a scheduling delay.
        let flags = fcntl(&server, FcntlArg::F_GETFL).unwrap();
        assert_eq!(flags & OFlag::O_NONBLOCK.bits(), 0);
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client.write_all(&[0, 0]).unwrap();
        let worker = std::thread::spawn(move || {
            super::super::protocol::handle(server, &[], &Default::default(), |_, _, _, _| {
                panic!("unexpected sign")
            })
            .unwrap_err()
        });
        client.write_all(&[0, 1, 11]).unwrap();
        let mut header = [0; 5];
        client.read_exact(&mut header).unwrap();
        assert_eq!(header, [0, 0, 0, 5, 12]);
        drop(client);
        worker.join().unwrap();
        fs::rename(&path, dir.path().join("old")).unwrap();
        fs::write(&path, b"unrelated").unwrap();
        drop(socket);
        assert_eq!(fs::read(path).unwrap(), b"unrelated");
    }
}
