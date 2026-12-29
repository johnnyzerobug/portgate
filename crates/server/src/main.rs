//! PortGate server binary entry point.
//!
//! Full assembly and HTTP/TLS/QUIC startup is delivered in Wave 2A.

fn main() {
    println!("portgate-server {}", env!("CARGO_PKG_VERSION"));
}
