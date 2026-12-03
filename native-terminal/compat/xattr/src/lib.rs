//! The xattr API used by zed-async-tar, backed by a version compatible with current Linux libc.
pub use current_xattr::{get, set};
