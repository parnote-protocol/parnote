// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runtime shims shared by every FFI-facing module: the executor that drives
//! `parnote-sdk-core`'s futures and the operating-system random source.
//!
//! With the `native` feature these are the SDK's host implementations. Without
//! it (`wasm32-unknown-unknown`, `parnote-sdk-wasm`) every transport is a
//! synchronous host callback (a synchronous `XMLHttpRequest` inside a dedicated
//! browser Worker), so the SDK's futures complete on their first poll and the
//! executor only has to poll once; randomness comes from `getrandom`
//! (`crypto.getRandomValues` in the browser).

#[cfg(feature = "native")]
pub use parnote_sdk_core::platform::{block_on, native::OsRng};

#[cfg(not(feature = "native"))]
pub use rand_core::OsRng;

/// Single-poll executor for builds without the `native` feature.
///
/// Every I/O path of `parnote-ffi-common` without `native` is a synchronous
/// host callback, so no SDK future ever returns `Pending`. A future that does
/// would be a wiring bug (an asynchronous transport plugged into a synchronous
/// driver); this executor then panics loudly instead of spinning forever or
/// silently dropping a deadline-bound swap step.
#[cfg(not(feature = "native"))]
pub fn block_on<F: core::future::Future>(fut: F) -> F::Output {
    use core::task::{Context, Poll, Waker};
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = core::pin::pin!(fut);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => {
            panic!("parnote-ffi-common: an SDK future returned Pending under the synchronous host runtime")
        }
    }
}

#[cfg(all(test, not(feature = "native")))]
mod tests {
    use super::*;

    #[test]
    fn ready_futures_complete_on_first_poll() {
        assert_eq!(block_on(async { 7u8 }), 7);
    }

    #[test]
    #[should_panic(expected = "returned Pending")]
    fn pending_futures_panic_instead_of_spinning() {
        block_on(core::future::pending::<()>());
    }
}
