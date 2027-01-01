// SPDX-License-Identifier: MPL-2.0

use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let mode = std::env::args().nth(1).expect("fixture mode");
    match mode.as_str() {
        "echo" => {
            let mut input = io::stdin().lock();
            let mut output = io::stdout().lock();
            let mut buf = [0; 16 * 1024];
            loop {
                let size = input.read(&mut buf)?;
                if size == 0 {
                    break;
                }
                output.write_all(&buf[..size])?;
                output.flush()?;
            }
            // This marker can arrive only after the bridge closed child stdin.
            output.write_all(b"EOF")?;
            output.flush()
        }
        "exit" => std::process::exit(23),
        "blocked-output" => {
            let mut output = io::stdout().lock();
            output.write_all(b"ready")?;
            output.flush()?;
            loop {
                output.write_all(&[0x5a; 16 * 1024])?;
                output.flush()?;
            }
        }
        _ => panic!("invalid fixture mode"),
    }
}
