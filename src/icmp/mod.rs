//! Carries WireGuard messages inside ICMP echo messages.
//!
//! The client only ever sends echo requests and the server only ever sends echo
//! replies, so the traffic crosses NATs and firewalls the way ping does.

pub mod client;
pub mod server;
pub mod socket;
pub mod window;
pub mod wire;
