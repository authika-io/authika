//! Time the accepted Argon2id profiles on this machine. Synthetic input only.
use argon2::{Algorithm, Argon2, Params, Version};
use std::time::Instant;

// Keep in step with the profiles in password_policy/credential.rs.
const PROFILES: [(&str, u32, u32); 2] = [("current", 32768, 3), ("previous", 19456, 2)];

fn main() {
    for (name, memory, passes) in PROFILES {
        let params = Params::new(memory, passes, 1, Some(32)).expect("valid profile");
        let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut output = [0; 32];
        let mut samples: Vec<u128> = (0..50u8)
            .map(|salt| {
                let start = Instant::now();
                hasher
                    .hash_password_into(b"synthetic input", &[salt; 16], &mut output)
                    .expect("hash");
                start.elapsed().as_micros()
            })
            .collect();
        samples.sort_unstable();
        println!(
            "{name}: {memory} KiB, {passes} passes, p50 {} us, p95 {} us",
            samples[24], samples[47]
        );
    }
}
