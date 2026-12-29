//! Test-only helpers for asserting multi-row writes are atomic, and for
//! letting another writer in between two store calls ([`Turns`]).
//!
//! A crash cannot be simulated in-process, but the state a crash would
//! freeze can be *observed*: if a logical update is two separate writes,
//! a concurrent reader can catch the store between them. These helpers run
//! a sequence of updates while observer tasks hammer the row currently
//! being updated, so a non-atomic implementation is caught in the window a
//! crash would have exposed.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Poll;

/// Run `step(0..n)` in order while `OBSERVERS` tasks repeatedly call
/// `check(i)` on the step currently in flight. `check` returns a
/// description of a violated invariant, or `None`. The invariant must hold
/// before, during and after its step — each step should move one row from
/// one state to another exactly once.
///
/// Panics with the first violation observed.
pub(crate) async fn assert_never_observed<S, SF, C, CF>(n: usize, step: S, check: C)
where
    S: Fn(usize) -> SF,
    SF: Future<Output = ()>,
    C: Fn(usize) -> CF + Clone + Send + Sync + 'static,
    CF: Future<Output = Option<String>> + Send,
{
    const OBSERVERS: usize = 4;
    let current = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let mut observers = Vec::new();
    for _ in 0..OBSERVERS {
        let current = current.clone();
        let done = done.clone();
        let check = check.clone();
        observers.push(tokio::spawn(async move {
            while !done.load(Ordering::Acquire) {
                if let Some(violation) = check(current.load(Ordering::Acquire)).await {
                    return Some(violation);
                }
                tokio::task::yield_now().await;
            }
            None
        }));
    }
    for i in 0..n {
        current.store(i, Ordering::Release);
        step(i).await;
    }
    done.store(true, Ordering::Release);
    for observer in observers {
        if let Some(violation) = observer.await.expect("observer panicked") {
            panic!("non-atomic update observed: {violation}");
        }
    }
}

/// A runtime that finishes blocking work, and so the store's calls, one at a
/// time and in order.
static ONE_AT_A_TIME: std::sync::LazyLock<tokio::runtime::Runtime> =
    std::sync::LazyLock::new(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .expect("build a runtime")
    });

/// A future run one store call at a time, so that something else can act
/// between any two of them. How busy the machine is makes no difference: a
/// store call never finishes in the poll that starts it, and every one is a
/// pause of its own.
pub(crate) struct Turns<F: Future> {
    future: Pin<Box<F>>,
    woken: Arc<Woken>,
}

struct Woken(tokio::sync::Notify);

impl std::task::Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

impl<F: Future> Turns<F> {
    pub(crate) fn new(future: F) -> Self {
        let woken = Woken(tokio::sync::Notify::new());
        // The first turn waits for nothing.
        woken.0.notify_one();
        Self {
            future: Box::pin(future),
            woken: Arc::new(woken),
        }
    }

    /// Go on, once there is something to go on with, to the next pause. What
    /// the future returned, or `None` when it paused: the store call it
    /// started is then finished, and the future has yet to see its result.
    pub(crate) async fn turn(&mut self) -> Option<F::Output> {
        self.woken.0.notified().await;
        let polled = {
            // The only thread for blocking work waits until the poll is over.
            let (held, release) = std::sync::mpsc::channel::<()>();
            ONE_AT_A_TIME.spawn_blocking(move || release.recv());
            let _held = held;
            let _runtime = ONE_AT_A_TIME.enter();
            let waker = Arc::clone(&self.woken).into();
            self.future
                .as_mut()
                .poll(&mut std::task::Context::from_waker(&waker))
        };
        match polled {
            Poll::Ready(output) => Some(output),
            Poll::Pending => {
                // Its turn comes after the store call.
                ONE_AT_A_TIME.spawn_blocking(|| ()).await.unwrap();
                None
            }
        }
    }

    /// Pause `n` times. What the future returned if it was done before.
    pub(crate) async fn pause(&mut self, n: usize) -> Option<F::Output> {
        for _ in 0..n {
            if let Some(output) = self.turn().await {
                return Some(output);
            }
        }
        None
    }

    /// Run to the end. `None` when it waits for something that is not a store
    /// call under way, such as a lock that a paused future holds.
    pub(crate) async fn run(&mut self) -> Option<F::Output> {
        let patience = std::time::Duration::from_millis(200);
        loop {
            let ready = tokio::time::timeout(patience, self.woken.0.notified());
            ready.await.ok()?;
            self.woken.0.notify_one();
            if let Some(output) = self.turn().await {
                return Some(output);
            }
        }
    }

    /// The rest of it, without pauses.
    pub(crate) async fn finish(self) -> F::Output {
        self.future.await
    }
}
