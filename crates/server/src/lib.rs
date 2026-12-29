//! PortGate single-binary server library.
//!
//! Module layout is fixed in Wave 0 so Wave 1B (`db`, `domain`, `services`)
//! and Wave 2A (`api`, `gateway`, `main`) can proceed without modifying `lib.rs`.

pub mod api;
pub mod db;
pub mod domain;
pub mod gateway;
pub mod services;
