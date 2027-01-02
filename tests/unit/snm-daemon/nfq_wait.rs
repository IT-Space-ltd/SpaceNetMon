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

#[test]
fn poisoned_queue_lock_is_reported_as_a_broken_pipe() {
    let Ok(queue) = Queue::open() else {
        return;
    };
    let queue = Arc::new(Mutex::new(queue));
    let poisoned_queue = Arc::clone(&queue);
    let poisoned = std::thread::spawn(move || {
        let _guard = poisoned_queue.lock().unwrap();
        panic!("intentional NFQUEUE lock test poison");
    })
    .join();
    assert!(poisoned.is_err());

    let shutdown = ShutdownPipe::new().expect("shutdown pipe");
    let error = wait_for_queue(&queue, shutdown.wait_fd(), Some(Duration::from_millis(1)))
        .expect_err("poisoned queue lock must fail explicitly");
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    assert!(error.to_string().contains("NFQUEUE lock is poisoned"));
}
