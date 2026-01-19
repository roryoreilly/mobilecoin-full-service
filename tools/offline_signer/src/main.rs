// Offline signer for MobileCoin transactions using raw private keys
//
// This tool signs unsigned transaction proposals from full-service using
// raw spend_private_key and view_private_key (hex-encoded).

use anyhow::{anyhow, Result};
use clap::Parser;
use mc_account_keys::AccountKey;
use mc_crypto_keys::RistrettoPrivate;
use mc_crypto_ring_signature_signer::LocalRingSigner;
use mc_transaction_core::{
    onetime_keys::recover_onetime_private_key, ring_signature::KeyImage, tx::TxOut, Amount, TokenId,
};
use mc_transaction_extra::UnsignedTx;
use serde::{Deserialize, Serialize};
use std::fs;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Hex-encoded spend private key (32 bytes)
    #[arg(long)]
    spend_private_key: String,

    /// Hex-encoded view private key (32 bytes)
    #[arg(long)]
    view_private_key: String,

    /// Path to unsigned_tx_proposal JSON file (from full-service
    /// build_unsigned_transaction)
    #[arg(long)]
    input: String,

    /// Path to output signed tx_proposal JSON file
    #[arg(long)]
    output: String,
}

// Structures to match full-service JSON format

#[derive(Debug, Deserialize)]
struct FullServiceResponse {
    result: Option<UnsignedTxProposalWrapper>,
    error: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct UnsignedTxProposalWrapper {
    account_id: String,
    unsigned_tx_proposal: UnsignedTxProposalJson,
}

#[derive(Debug, Clone, Deserialize)]
struct UnsignedTxProposalJson {
    unsigned_tx_proto_bytes_hex: String,
    unsigned_input_txos: Vec<UnsignedInputTxoJson>,
    payload_txos: Vec<OutputTxoJson>,
    change_txos: Vec<OutputTxoJson>,
}

#[derive(Debug, Clone, Deserialize)]
struct UnsignedInputTxoJson {
    tx_out_proto: String,
    subaddress_index: String,
    amount: AmountJson,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct OutputTxoJson {
    tx_out_proto: String,
    recipient_public_address_b58: String,
    confirmation_number: String,
    amount: AmountJson,
    #[serde(skip_serializing_if = "Option::is_none")]
    shared_secret: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct AmountJson {
    value: String,
    token_id: String,
}

// Output structures

#[derive(Debug, Serialize)]
struct SignedTxProposalJson {
    tx_proto: String,
    input_txos: Vec<InputTxoJson>,
    payload_txos: Vec<OutputTxoJson>,
    change_txos: Vec<OutputTxoJson>,
}

#[derive(Debug, Serialize)]
struct InputTxoJson {
    tx_out_proto: String,
    subaddress_index: String,
    key_image: String,
    amount: AmountJson,
}

#[derive(Debug, Serialize)]
struct OutputJson {
    method: String,
    result: SignedTxProposalResult,
    jsonrpc: String,
    id: u32,
}

#[derive(Debug, Serialize)]
struct SignedTxProposalResult {
    tx_proposal: SignedTxProposalJson,
}

fn main() -> Result<()> {
    let args = Args::parse();

    // Decode spend private key
    let mut spend_bytes = [0u8; 32];
    hex::decode_to_slice(&args.spend_private_key, &mut spend_bytes)
        .map_err(|e| anyhow!("Invalid spend_private_key hex: {}", e))?;
    let spend_private_key: RistrettoPrivate = (&spend_bytes)
        .try_into()
        .map_err(|_| anyhow!("Invalid spend_private_key bytes - not a valid scalar"))?;

    // Decode view private key
    let mut view_bytes = [0u8; 32];
    hex::decode_to_slice(&args.view_private_key, &mut view_bytes)
        .map_err(|e| anyhow!("Invalid view_private_key hex: {}", e))?;
    let view_private_key: RistrettoPrivate = (&view_bytes)
        .try_into()
        .map_err(|_| anyhow!("Invalid view_private_key bytes - not a valid scalar"))?;

    // Create account key
    let account_key = AccountKey::new(&spend_private_key, &view_private_key);

    println!("Loaded account key from raw private keys");

    // Read unsigned tx proposal
    let input_data =
        fs::read_to_string(&args.input).map_err(|e| anyhow!("Failed to read input file: {}", e))?;

    let response: FullServiceResponse = serde_json::from_str(&input_data)
        .map_err(|e| anyhow!("Failed to parse input JSON: {}", e))?;

    let wrapper = response
        .result
        .ok_or_else(|| anyhow!("No result in response. Error: {:?}", response.error))?;

    let unsigned_proposal = wrapper.unsigned_tx_proposal;

    println!(
        "Loaded unsigned tx proposal with {} inputs",
        unsigned_proposal.unsigned_input_txos.len()
    );

    // Decode the unsigned tx protobuf
    let unsigned_tx_bytes = hex::decode(&unsigned_proposal.unsigned_tx_proto_bytes_hex)
        .map_err(|e| anyhow!("Failed to decode unsigned_tx_proto_bytes_hex: {}", e))?;

    let unsigned_tx: UnsignedTx = mc_util_serial::decode(&unsigned_tx_bytes)
        .map_err(|e| anyhow!("Failed to decode UnsignedTx protobuf: {}", e))?;

    println!("Decoded unsigned transaction");

    // Process input TXOs and compute key images
    let mut input_txos = Vec::new();
    for input in &unsigned_proposal.unsigned_input_txos {
        let tx_out_bytes = hex::decode(&input.tx_out_proto)
            .map_err(|e| anyhow!("Failed to decode tx_out_proto: {}", e))?;
        let tx_out: TxOut = mc_util_serial::decode(&tx_out_bytes)
            .map_err(|e| anyhow!("Failed to decode TxOut protobuf: {}", e))?;

        let subaddress_index: u64 = input
            .subaddress_index
            .parse()
            .map_err(|e| anyhow!("Invalid subaddress_index: {}", e))?;

        // Compute key image
        let tx_out_public_key = mc_crypto_keys::RistrettoPublic::try_from(&tx_out.public_key)
            .map_err(|e| anyhow!("Invalid tx_out public key: {:?}", e))?;

        let onetime_private_key = recover_onetime_private_key(
            &tx_out_public_key,
            account_key.view_private_key(),
            &account_key.subaddress_spend_private(subaddress_index),
        );

        let key_image = KeyImage::from(&onetime_private_key);

        input_txos.push(InputTxoJson {
            tx_out_proto: input.tx_out_proto.clone(),
            subaddress_index: input.subaddress_index.clone(),
            key_image: hex::encode(key_image.as_ref()),
            amount: input.amount.clone(),
        });
    }

    println!("Computed {} key images", input_txos.len());

    // Sign the transaction
    let signer = LocalRingSigner::from(&account_key);
    let mut rng = rand::thread_rng();
    let signed_tx = unsigned_tx
        .sign(&signer, None, &mut rng)
        .map_err(|e| anyhow!("Failed to sign transaction: {:?}", e))?;

    println!("Transaction signed successfully!");

    // Encode signed transaction
    let tx_bytes = mc_util_serial::encode(&signed_tx);
    let tx_proto_hex = hex::encode(&tx_bytes);

    // Build output
    let signed_proposal = SignedTxProposalJson {
        tx_proto: tx_proto_hex,
        input_txos,
        payload_txos: unsigned_proposal.payload_txos.clone(),
        change_txos: unsigned_proposal.change_txos.clone(),
    };

    let output = OutputJson {
        method: "sign_tx".to_string(),
        result: SignedTxProposalResult {
            tx_proposal: signed_proposal,
        },
        jsonrpc: "2.0".to_string(),
        id: 1,
    };

    // Write output
    let output_json = serde_json::to_string_pretty(&output)
        .map_err(|e| anyhow!("Failed to serialize output: {}", e))?;

    fs::write(&args.output, &output_json)
        .map_err(|e| anyhow!("Failed to write output file: {}", e))?;

    println!("Signed transaction written to: {}", args.output);

    Ok(())
}
