//! PortGate Windows lightweight native UI desktop client library.
//!
//! Decouples view-model projection, strict mapping validation, notification edge-detection,
//! system tray orchestration, and live `portgate-client-core` integration from the Slint UI shell
//! so every non-rendering behavior is thoroughly unit-tested on any host OS.

pub mod app;
pub mod clipboard;
pub mod controller;
pub mod dialog;
pub mod state;
pub mod tray;
