//! SQLite WAL persistence and versioned migrations.
//!
//! `migrations` is delivered in Wave 0; repositories and transactions are added in Wave 1B.

pub mod migrations;

pub use migrations::{apply_pragmas, run_migrations, MigrationError, INITIAL_SCHEMA_SQL};
