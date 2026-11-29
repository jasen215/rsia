//! `SeamFuture`, the only async expression the seam allows.

/// A boxed, sendable future carrying a borrowed lifetime.
///
/// Every trait method that is asynchronous returns this type instead of using
/// `async fn`, so the traits stay object-safe. It is the only
/// `Pin<Box<dyn Future>>` in the crate.
pub type SeamFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
