// God Mode v47 — Rust port (server.js + index.js), 1:1 behavior for Vercel Rust runtime.
pub mod config;
pub mod crypto;
pub mod shield;
pub mod state;
pub mod kv;
pub mod bank;
pub mod assets;
pub mod fire;
pub mod admin_pages;
pub mod routes;

pub use state::ST;
