//! Ядро Arsenal: хранилище, записи, генерация, ssh-agent.
pub mod agent;
pub mod error;
pub mod generate;
pub mod header;
pub mod ipc;
pub mod model;
pub mod sshkey;
pub mod totp;
pub mod vault;

pub use error::{Error, Result};
pub use keepass;
