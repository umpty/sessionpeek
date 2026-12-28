#![deny(unsafe_code)]

//! Tells what a session cookie or token is, what others can read in it and what is weak, from text alone.
//!
//! [`input`] reads the value, [`formats`] recognises it, [`cookie`] judges the line it was set in, [`secrets`] tries a short
//! list of known secrets, and [`report`] writes the result. Nothing here opens a network connection or runs data that it reads.

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("sessionpeek supports Linux and macOS");

pub mod analyze;
pub mod b64;
pub mod cli;
pub mod content;
pub mod cookie;
pub mod formats;
pub mod input;
pub mod json;
pub mod model;
pub mod report;
pub mod secret;
pub mod secrets;
pub mod text;
pub mod time;
