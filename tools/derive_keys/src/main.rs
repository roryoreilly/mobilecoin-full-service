//! Utility to derive spend public key from spend private key for MobileCoin
//!
//! Usage: cargo run -- <spend_private_key_hex>

use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT, ristretto::CompressedRistretto, scalar::Scalar,
};

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.len() != 2 {
        eprintln!("Usage: {} <spend_private_key_hex>", args[0]);
        eprintln!("\nExample:");
        eprintln!(
            "  {} efd9d713e39cf3660125aa1204c834c95c0f2552d155e7f77302809b6b641f01",
            args[0]
        );
        std::process::exit(1);
    }

    let spend_private_key_hex = &args[1];

    // Decode hex to bytes
    let spend_private_bytes = match hex::decode(spend_private_key_hex) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("Error decoding hex: {}", e);
            std::process::exit(1);
        }
    };

    if spend_private_bytes.len() != 32 {
        eprintln!("Error: spend_private_key must be exactly 32 bytes (64 hex characters)");
        eprintln!("Got {} bytes", spend_private_bytes.len());
        std::process::exit(1);
    }

    // Convert to array
    let mut spend_private_array = [0u8; 32];
    spend_private_array.copy_from_slice(&spend_private_bytes);

    // Create scalar from bytes (MobileCoin uses Ristretto255)
    // The private key is a scalar, public key is scalar * basepoint
    let scalar = Scalar::from_bytes_mod_order(spend_private_array);

    // Derive public key: P = s * G
    let public_point = scalar * RISTRETTO_BASEPOINT_POINT;

    // Compress to get the standard representation
    let compressed: CompressedRistretto = public_point.compress();
    let spend_public_key_hex = hex::encode(compressed.as_bytes());

    println!("=== MobileCoin Key Derivation ===\n");
    println!("spend_private_key: {}", spend_private_key_hex);
    println!("spend_public_key:  {}\n", spend_public_key_hex);
    println!(
        "You can now use these values with the full-service API to import a view-only account."
    );
}
