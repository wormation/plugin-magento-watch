use std::process::Command;

fn main() {
    for file in ["catalog.py", "openapi.json"] {
        println!("cargo:rerun-if-changed={file}");
    }
    let status = Command::new("python3")
        .arg("catalog.py")
        .arg(std::env::var_os("OUT_DIR").unwrap())
        .status()
        .expect("Python 3 is needed to compile the operation catalog");
    assert!(status.success(), "catalog validation failed");
}
