//! Each tool's `patched-cryptoki` feature must name every part that the patched binding makes
//! possible. The tests that link the patched binding see the workspace's unified
//! features. So if one manifest lacked a part, those tests would still pass, and that tool, when
//! built alone, would lack the part.

use std::path::Path;

#[test]
fn every_tool_turns_on_what_the_patched_binding_makes_possible() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for (dir, own) in [("cli", &[][..]), ("caprobe", &["kwp"][..]), ("camigrate", &["kwp"][..])] {
        let path = crates.join(dir).join("Cargo.toml");
        let manifest: toml::Table = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let features = manifest["features"]["patched-cryptoki"]
            .as_array()
            .unwrap_or_else(|| panic!("{} has no `patched-cryptoki` feature", path.display()));
        let names: Vec<&str> = features.iter().filter_map(toml::Value::as_str).collect();
        for part in own {
            assert!(names.contains(part), "{}: `patched-cryptoki` lacks `{part}`: {names:?}", path.display());
            if *part == "kwp" {
                let kwp: Vec<&str> = manifest["features"]["kwp"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{} has no `kwp` feature", path.display()))
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .collect();
                assert!(
                    kwp.contains(&"cakeys-pkcs11/kwp"),
                    "{}: `kwp` does not enable `cakeys-pkcs11/kwp`: {kwp:?}",
                    path.display()
                );
            }
        }
    }
}
