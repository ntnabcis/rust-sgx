//! Example SGX enclave application demonstrating custom usercall extensions.
//!
//! This example shows how to use a custom usercall handler in the runner
//! to intercept and handle specific network connections. When the enclave
//! connects to "cat", the runner intercepts this and provides a simple
//! echo service instead of making a real network connection.
//!
//! # Architecture
//! 
//! 1. Enclave attempts to connect to "cat" (a special marker address)
//! 2. Runner intercepts this connection request via UsercallExtension
//! 3. Runner provides an echo service that reflects data back
//! 4. Enclave sends "Hello, world!" and receives it back
//!
//! This demonstrates how custom usercall handlers can be used to:
//! - Mock external services for testing
//! - Implement custom protocols
//! - Add additional security or logging layers

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;

fn main() -> std::io::Result<()> {
    // Connect to "cat" - this is intercepted by the custom usercall handler
    // in the runner, not a real network connection
    let mut stream = BufReader::new(TcpStream::connect("cat")?);

    // Send a message to the echo service
    stream.get_mut().write_all(b"Hello, world!\n")?;

    // Read the echoed response
    let mut echo = String::new();
    let mut b = BufReader::new(stream);
    b.read_line(&mut echo)?;
    
    // Print the received echo
    println!("{}", echo);

    Ok(())
}
