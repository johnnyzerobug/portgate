//! SQLite WAL persistence, versioned migrations, models, and repository helpers.

pub mod migrations;
pub mod models;
pub mod repo;

use std::time::{SystemTime, UNIX_EPOCH};

use uuid::Uuid;

pub use migrations::{apply_pragmas, run_migrations, MigrationError, INITIAL_SCHEMA_SQL};
pub use models::*;
pub use repo::Database;

/// Generates a time-ordered UUID v7 primary key string per LLD §1.
pub fn new_id() -> String {
    Uuid::now_v7().to_string()
}

/// Returns current authoritative UTC Unix timestamp in milliseconds.
pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
