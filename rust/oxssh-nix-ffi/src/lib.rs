//! `OxAppTransport v1` protocol engine, capability discovery, and lock-free
//! stream bridge for the OxSSH Nix Store plugin (`oxssh://`) and remote helper.
//!
//! `unsafe` code is strictly isolated to [`sys`] (POSIX fd/poll syscalls) and
//! [`ffi`] (C ABI shims). All protocol framing, validation, credit accounting,
//! and bridge state machines are pure safe Rust.

pub mod bridge;
pub mod channel;
pub mod error;
pub mod ffi;
pub mod probe;
pub mod protocol;
pub mod sys;

#[cfg(test)]
mod tests;
