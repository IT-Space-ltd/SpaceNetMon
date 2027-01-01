//! Linux descriptor waits shared by the NFQUEUE worker threads.
//!
//! The workers keep nfq's nonblocking receive mode so packets already batched
//! inside the library are drained without extra latency. Once the library and
//! kernel socket are empty they must not sleep-poll: this module waits on the
//! netlink descriptor and a shutdown pipe in one `poll(2)` call.

#![cfg(target_os = "linux")]

use nfq::Queue;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DescriptorWait {
    Ready,
    Shutdown,
    Timeout,
}

/// One-shot pipe used to interrupt a worker's otherwise unbounded poll.
/// The worker borrows only the raw read descriptor; the owner joins the
/// worker before this value is dropped, so the descriptor cannot outlive it.
pub(crate) struct ShutdownPipe {
    read: OwnedFd,
    write: OwnedFd,
}

impl ShutdownPipe {
    pub(crate) fn new() -> io::Result<Self> {
        let mut fds = [-1; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pipe2 returned ownership of both descriptors exactly once.
        Ok(Self {
            read: unsafe { OwnedFd::from_raw_fd(fds[0]) },
            write: unsafe { OwnedFd::from_raw_fd(fds[1]) },
        })
    }

    pub(crate) fn wait_fd(&self) -> RawFd {
        self.read.as_raw_fd()
    }

    pub(crate) fn signal(&self) {
        loop {
            let byte = 1_u8;
            let written = unsafe {
                libc::write(
                    self.write.as_raw_fd(),
                    (&byte as *const u8).cast::<libc::c_void>(),
                    1,
                )
            };
            if written == 1 {
                return;
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // A full pipe is already signaled. Other errors cannot be usefully
            // recovered here; shutdown still has the atomic stop flag as a
            // fallback for error paths that time out.
            return;
        }
    }
}

fn poll_timeout_ms(timeout: Option<Duration>) -> libc::c_int {
    match timeout {
        None => -1,
        Some(timeout) => {
            let micros = timeout.as_micros();
            if micros == 0 {
                0
            } else {
                micros.div_ceil(1000).min(libc::c_int::MAX as u128) as libc::c_int
            }
        }
    }
}

/// Wait until `fd` is readable, the shutdown pipe is signaled, or `timeout`
/// elapses. `EINTR` retries are hidden from callers. Unexpected descriptor
/// errors are returned instead of being converted into a polling loop.
pub(crate) fn wait_for_fd(
    fd: RawFd,
    shutdown_fd: RawFd,
    timeout: Option<Duration>,
) -> io::Result<DescriptorWait> {
    loop {
        let mut fds = [
            libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: shutdown_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let result = unsafe {
            libc::poll(
                fds.as_mut_ptr(),
                fds.len() as libc::nfds_t,
                poll_timeout_ms(timeout),
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if result == 0 {
            return Ok(DescriptorWait::Timeout);
        }
        if fds[1].revents & libc::POLLNVAL != 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        if fds[1].revents != 0 {
            return Ok(DescriptorWait::Shutdown);
        }
        if fds[0].revents & libc::POLLNVAL != 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        if fds[0].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) != 0 {
            return Ok(DescriptorWait::Ready);
        }
    }
}

/// Extract the queue descriptor only for the duration of the lock. The queue
/// is owned by an `Arc` shared with the worker, so the descriptor remains
/// open while the worker polls it; keeping the mutex held during the poll
/// would block verdicts and dynamic queue reconfiguration.
pub(crate) fn wait_for_queue(
    queue: &Arc<Mutex<Queue>>,
    shutdown_fd: RawFd,
    timeout: Option<Duration>,
) -> io::Result<DescriptorWait> {
    let fd = queue
        .lock()
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "NFQUEUE lock is poisoned"))?
        .as_raw_fd();
    wait_for_fd(fd, shutdown_fd, timeout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn pipe_pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        (unsafe { OwnedFd::from_raw_fd(fds[0]) }, unsafe {
            OwnedFd::from_raw_fd(fds[1])
        })
    }

    #[test]
    fn timeout_is_reported_without_shutdown() {
        let (target_read, _target_write) = pipe_pair();
        let shutdown = ShutdownPipe::new().expect("shutdown pipe");
        let started = Instant::now();
        let result = wait_for_fd(
            target_read.as_raw_fd(),
            shutdown.wait_fd(),
            Some(Duration::from_millis(25)),
        )
        .expect("wait");
        assert_eq!(result, DescriptorWait::Timeout);
        assert!(started.elapsed() >= Duration::from_millis(20));
    }

    #[test]
    fn shutdown_pipe_interrupts_unbounded_wait() {
        let (target_read, _target_write) = pipe_pair();
        let shutdown = ShutdownPipe::new().expect("shutdown pipe");
        shutdown.signal();
        let result = wait_for_fd(target_read.as_raw_fd(), shutdown.wait_fd(), None).expect("wait");
        assert_eq!(result, DescriptorWait::Shutdown);
    }

    #[test]
    fn readable_target_wins_before_timeout() {
        let (target_read, target_write) = pipe_pair();
        let shutdown = ShutdownPipe::new().expect("shutdown pipe");
        let byte = 7_u8;
        assert_eq!(
            unsafe {
                libc::write(
                    target_write.as_raw_fd(),
                    (&byte as *const u8).cast::<libc::c_void>(),
                    1,
                )
            },
            1
        );
        let result = wait_for_fd(
            target_read.as_raw_fd(),
            shutdown.wait_fd(),
            Some(Duration::from_secs(5)),
        )
        .expect("wait");
        assert_eq!(result, DescriptorWait::Ready);
    }

    #[test]
    fn queue_descriptor_wait_is_ready_timeout_shutdown_or_explicitly_unavailable() {
        let Ok(queue) = Queue::open() else {
            return;
        };
        let queue = Arc::new(Mutex::new(queue));
        let shutdown = ShutdownPipe::new().expect("shutdown pipe");
        let result = wait_for_queue(&queue, shutdown.wait_fd(), Some(Duration::from_millis(1)));
        assert!(
            matches!(result, Ok(DescriptorWait::Timeout) | Err(_)),
            "{result:?}"
        );
        shutdown.signal();
        let result = wait_for_queue(&queue, shutdown.wait_fd(), None);
        assert_eq!(result.ok(), Some(DescriptorWait::Shutdown));
    }
}
