// SPDX-License-Identifier: MPL-2.0

#[path = "../../rust/src/windows_name_observation.rs"]
mod windows_name_observation;

fn main() -> std::io::Result<()> {
    let directory = std::env::args_os().nth(1).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "directory required")
    })?;
    let snapshot = windows_name_observation::observe(std::path::Path::new(&directory))?;
    println!(
        "{}",
        if snapshot.case_sensitive {
            "sensitive"
        } else {
            "insensitive"
        }
    );
    for name in &snapshot.names {
        assert!(snapshot.contains_exact(name));
        for byte in name {
            print!("{byte:02x}");
        }
        println!();
    }
    Ok(())
}
