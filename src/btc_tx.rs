//! Audited `rust-bitcoin` v0.2 Transaction Builder, BIP-174 PSBT Engine & BIP-84 SegWit Signer.
//!
//! All elliptic-curve operations, BIP-143 sighash computation, Bech32 address
//! validation, and BIP-174 PSBT serialization delegate strictly to the audited
//! `bitcoin` + `secp256k1` crates rather than custom cryptographic math.

use std::str::FromStr;

use bip39::Mnemonic;
use bitcoin::absolute::LockTime;
use bitcoin::bip32::{DerivationPath, Xpriv};
use zeroize::Zeroizing;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::ecdsa::Signature as BtcEcdsaSig;
use bitcoin::hashes::Hash;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Txid, Witness,
};

const DUST_THRESHOLD_SATS: u64 = 546;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtcNetwork {
    Mainnet,
    Testnet,
    Signet,
}

impl BtcNetwork {
    pub fn to_bitcoin_network(self) -> Network {
        match self {
            BtcNetwork::Mainnet => Network::Bitcoin,
            BtcNetwork::Testnet => Network::Testnet,
            BtcNetwork::Signet => Network::Signet,
        }
    }

    pub fn coin_type(self) -> u32 {
        match self {
            BtcNetwork::Mainnet => 0,
            BtcNetwork::Testnet | BtcNetwork::Signet => 1,
        }
    }
}

#[derive(Clone, Debug)]
pub struct UtxoInput {
    pub txid_hex: String,
    pub vout: u32,
    pub value_sats: u64,
    pub address_index: u32,
}

#[derive(Clone, Debug)]
pub struct SignedTxPackage {
    pub txid: String,
    pub raw_tx_hex: String,
    pub vbytes: usize,
    pub fee_sats: u64,
    pub change_sats: u64,
    pub psbt_base64: String,
}

#[derive(Clone, Debug)]
pub struct PsbtOutputSummary {
    pub address: String,
    pub value_sats: u64,
}

#[derive(Clone, Debug)]
pub struct PsbtSummary {
    pub inputs_count: usize,
    pub total_input_sats: Option<u64>,
    pub outputs: Vec<PsbtOutputSummary>,
    pub total_output_sats: u64,
    pub fee_sats: Option<u64>,
    pub rbf_enabled: bool,
    pub signed_inputs: usize,
    pub finalized_inputs: usize,
}

/// Estimates P2WPKH transaction virtual size in vBytes.
pub fn estimate_p2wpkh_vbytes(num_inputs: usize, num_outputs: usize) -> u64 {
    // 10.5 header/overhead + 68 vBytes per P2WPKH input + 31 vBytes per P2WPKH output
    11 + (num_inputs as u64) * 68 + (num_outputs as u64) * 31
}

/// Deterministic largest-first coin selection with dust-safe change calculation.
pub fn select_utxos_and_fee(
    utxos: &[UtxoInput],
    send_sats: u64,
    fee_rate_sat_vb: u64,
) -> Result<(Vec<UtxoInput>, u64, u64), String> {
    if send_sats < DUST_THRESHOLD_SATS {
        return Err(format!(
            "Send amount ({send_sats} sats) is below the P2WPKH dust limit ({DUST_THRESHOLD_SATS} sats)."
        ));
    }
    if fee_rate_sat_vb == 0 {
        return Err("Fee rate must be at least 1 sat/vB.".into());
    }
    if utxos.is_empty() {
        return Err("No UTXOs available to spend.".into());
    }

    let mut sorted = utxos.to_vec();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.value_sats));

    let mut chosen = Vec::new();
    let mut total_in: u64 = 0;

    for u in sorted {
        chosen.push(u);
        total_in = total_in
            .checked_add(chosen.last().unwrap().value_sats)
            .ok_or_else(|| "UTXO sum overflow.".to_string())?;

        let fee_with_change = estimate_p2wpkh_vbytes(chosen.len(), 2) * fee_rate_sat_vb;
        if total_in >= send_sats + fee_with_change {
            let remainder = total_in - send_sats - fee_with_change;
            if remainder >= DUST_THRESHOLD_SATS {
                return Ok((chosen, fee_with_change, remainder));
            }
            // Absorb sub-dust remainder into miner fee (1-output tx)
            let fee_no_change = total_in - send_sats;
            return Ok((chosen, fee_no_change, 0));
        }

        let fee_no_change = estimate_p2wpkh_vbytes(chosen.len(), 1) * fee_rate_sat_vb;
        if total_in >= send_sats + fee_no_change {
            let exact_fee = total_in - send_sats;
            return Ok((chosen, exact_fee, 0));
        }
    }

    Err(format!(
        "Insufficient funds: available {total_in} sats cannot cover {send_sats} sats plus miner fee."
    ))
}

fn derive_bip84_key_on_branch(
    mnemonic_phrase: &str,
    network: BtcNetwork,
    branch: u32,
    index: u32,
) -> Result<(SecretKey, CompressedPublicKey, Address), String> {
    let mnemonic = Mnemonic::parse_normalized(mnemonic_phrase)
        .map_err(|e| format!("Invalid BIP-39 mnemonic: {e}"))?;
    let seed = Zeroizing::new(mnemonic.to_seed(""));
    let path_str = format!("m/84'/{}'/0'/{branch}/{index}", network.coin_type());
    let path = DerivationPath::from_str(&path_str)
        .map_err(|e| format!("Invalid BIP-84 path: {e}"))?;
    let secp = Secp256k1::new();
    let root = Xpriv::new_master(network.to_bitcoin_network(), &seed[..])
        .map_err(|e| format!("BIP-32 master key error: {e}"))?;
    let xprv = root
        .derive_priv(&secp, &path)
        .map_err(|e| format!("BIP-32 derivation failed: {e}"))?;

    let sk = xprv.private_key;
    let pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk);
    let cpk = CompressedPublicKey(pk);
    let addr = Address::p2wpkh(&cpk, network.to_bitcoin_network());
    Ok((sk, cpk, addr))
}

fn derive_bip84_key(
    mnemonic_phrase: &str,
    network: BtcNetwork,
    index: u32,
) -> Result<(SecretKey, CompressedPublicKey, Address), String> {
    derive_bip84_key_on_branch(mnemonic_phrase, network, 0, index)
}

/// Builds a spec-compliant BIP-174 unsigned PSBT for P2WPKH inputs and checks network address match.
pub fn build_real_bip174_psbt(
    mnemonic_phrase: &str,
    network: BtcNetwork,
    utxos: &[UtxoInput],
    destination: &str,
    send_sats: u64,
    fee_rate_sat_vb: u64,
) -> Result<(Psbt, Vec<UtxoInput>, u64, u64), String> {
    let btc_net = network.to_bitcoin_network();
    let dest_addr = Address::from_str(destination.trim())
        .map_err(|e| format!("Invalid Bitcoin address: {e}"))?
        .require_network(btc_net)
        .map_err(|e| format!("Address network mismatch: {e}"))?;

    let (chosen, fee_sats, change_sats) = select_utxos_and_fee(utxos, send_sats, fee_rate_sat_vb)?;

    let mut inputs = Vec::with_capacity(chosen.len());
    let mut prev_scripts = Vec::with_capacity(chosen.len());

    for u in &chosen {
        let txid = Txid::from_str(u.txid_hex.trim())
            .map_err(|e| format!("Invalid UTXO txid: {e}"))?;
        let (_sk, _cpk, own_addr) = derive_bip84_key(mnemonic_phrase, network, u.address_index)?;
        inputs.push(TxIn {
            previous_output: OutPoint { txid, vout: u.vout },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        });
        prev_scripts.push(own_addr.script_pubkey());
    }

    let mut outputs = vec![TxOut {
        value: Amount::from_sat(send_sats),
        script_pubkey: dest_addr.script_pubkey(),
    }];

    if change_sats >= DUST_THRESHOLD_SATS {
        let (_sk, _cpk, change_addr) = derive_bip84_key(mnemonic_phrase, network, 0)?;
        outputs.push(TxOut {
            value: Amount::from_sat(change_sats),
            script_pubkey: change_addr.script_pubkey(),
        });
    }

    let unsigned_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: inputs,
        output: outputs,
    };

    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx)
        .map_err(|e| format!("PSBT construction failed: {e}"))?;

    for (idx, u) in chosen.iter().enumerate() {
        psbt.inputs[idx].witness_utxo = Some(TxOut {
            value: Amount::from_sat(u.value_sats),
            script_pubkey: prev_scripts[idx].clone(),
        });
    }

    Ok((psbt, chosen, fee_sats, change_sats))
}

/// Signs all P2WPKH inputs with BIP-143 SegWit v0 sighash and returns a broadcast-ready raw hex tx.
pub fn sign_p2wpkh_psbt_and_finalize(
    mnemonic_phrase: &str,
    network: BtcNetwork,
    utxos: &[UtxoInput],
    destination: &str,
    send_sats: u64,
    fee_rate_sat_vb: u64,
) -> Result<SignedTxPackage, String> {
    let (psbt, chosen, fee_sats, change_sats) = build_real_bip174_psbt(
        mnemonic_phrase,
        network,
        utxos,
        destination,
        send_sats,
        fee_rate_sat_vb,
    )?;

    let psbt_base64 = psbt.to_string();
    let mut tx = psbt.unsigned_tx.clone();
    let secp = Secp256k1::new();

    for (idx, u) in chosen.iter().enumerate() {
        let (sk, cpk, own_addr) = derive_bip84_key(mnemonic_phrase, network, u.address_index)?;
        let script_code = own_addr.script_pubkey();
        let sighash = {
            let mut cache = SighashCache::new(&tx);
            cache
                .p2wpkh_signature_hash(
                    idx,
                    &script_code,
                    Amount::from_sat(u.value_sats),
                    EcdsaSighashType::All,
                )
                .map_err(|e| format!("BIP-143 sighash error on input {idx}: {e}"))?
        };
        let msg = Message::from_digest(sighash.to_byte_array());
        let raw_sig = secp.sign_ecdsa(&msg, &sk);
        let btc_sig = BtcEcdsaSig::sighash_all(raw_sig);
        tx.input[idx].witness = Witness::p2wpkh(&btc_sig, &cpk.0);
    }

    let raw_tx_hex = serialize_hex(&tx);
    let txid = tx.compute_txid().to_string();
    let vbytes = tx.vsize();

    Ok(SignedTxPackage {
        txid,
        raw_tx_hex,
        vbytes,
        fee_sats,
        change_sats,
        psbt_base64,
    })
}

/// Parses any Base64 BIP-174 PSBT into a human-readable verification summary for air-gapped review.
pub fn inspect_bip174_psbt(psbt_b64: &str, network: BtcNetwork) -> Result<PsbtSummary, String> {
    let psbt = Psbt::from_str(psbt_b64.trim())
        .map_err(|e| format!("Invalid BIP-174 Base64 PSBT: {e}"))?;
    let btc_net = network.to_bitcoin_network();

    let mut all_inputs_known = !psbt.inputs.is_empty();
    let mut total_in: u64 = 0;
    let mut signed_inputs: usize = 0;
    let mut finalized_inputs: usize = 0;

    for (idx, inp) in psbt.inputs.iter().enumerate() {
        if !inp.partial_sigs.is_empty() || inp.final_script_witness.is_some() {
            signed_inputs += 1;
        }
        if inp.final_script_witness.is_some() {
            finalized_inputs += 1;
        }
        if let Some(wu) = &inp.witness_utxo {
            total_in = total_in
                .checked_add(wu.value.to_sat())
                .ok_or_else(|| "PSBT input value overflow.".to_string())?;
        } else if let Some(prev_tx) = &inp.non_witness_utxo {
            let vout = psbt
                .unsigned_tx
                .input
                .get(idx)
                .map(|i| i.previous_output.vout as usize)
                .unwrap_or(usize::MAX);
            if let Some(prev_out) = prev_tx.output.get(vout) {
                total_in = total_in
                    .checked_add(prev_out.value.to_sat())
                    .ok_or_else(|| "PSBT input value overflow.".to_string())?;
            } else {
                all_inputs_known = false;
            }
        } else {
            all_inputs_known = false;
        }
    }

    let mut outputs = Vec::with_capacity(psbt.unsigned_tx.output.len());
    let mut total_out: u64 = 0;
    for out in &psbt.unsigned_tx.output {
        let sats = out.value.to_sat();
        total_out = total_out
            .checked_add(sats)
            .ok_or_else(|| "PSBT output value overflow.".to_string())?;
        let address = Address::from_script(&out.script_pubkey, btc_net)
            .map(|a| a.to_string())
            .unwrap_or_else(|_| format!("script:{}", out.script_pubkey.to_hex_string()));
        outputs.push(PsbtOutputSummary {
            address,
            value_sats: sats,
        });
    }

    let total_input_sats = if all_inputs_known { Some(total_in) } else { None };
    let fee_sats = total_input_sats.and_then(|tin| tin.checked_sub(total_out));
    let rbf_enabled = psbt
        .unsigned_tx
        .input
        .iter()
        .any(|i| i.sequence.is_rbf());

    Ok(PsbtSummary {
        inputs_count: psbt.inputs.len(),
        total_input_sats,
        outputs,
        total_output_sats: total_out,
        fee_sats,
        rbf_enabled,
        signed_inputs,
        finalized_inputs,
    })
}

/// Signs an imported unsigned BIP-174 PSBT strictly offline using BIP-84 P2WPKH keys
/// derived inside Zeroizing RAM from the unlocked `.vault` recovery phrase.
pub fn sign_imported_bip174_psbt(
    psbt_b64: &str,
    mnemonic_phrase: &str,
    network: BtcNetwork,
) -> Result<SignedTxPackage, String> {
    let mut psbt = Psbt::from_str(psbt_b64.trim())
        .map_err(|e| format!("Invalid BIP-174 Base64 PSBT: {e}"))?;
    if psbt.inputs.is_empty() {
        return Err("PSBT has zero inputs to sign.".into());
    }

    let mnemonic = Mnemonic::parse_normalized(mnemonic_phrase)
        .map_err(|e| format!("Invalid BIP-39 mnemonic: {e}"))?;
    let seed = Zeroizing::new(mnemonic.to_seed(""));
    let secp = Secp256k1::new();
    let root = Xpriv::new_master(network.to_bitcoin_network(), &seed[..])
        .map_err(|e| format!("BIP-32 master key error: {e}"))?;

    // Derive BIP-84 receive (0/0..20) and change (1/0..20) key ring in memory for script matching.
    let mut keyring: Vec<(ScriptBuf, SecretKey, CompressedPublicKey)> = Vec::with_capacity(40);
    for branch in 0..=1_u32 {
        for index in 0..20_u32 {
            let path_str = format!("m/84'/{}'/0'/{branch}/{index}", network.coin_type());
            let path = DerivationPath::from_str(&path_str)
                .map_err(|e| format!("Invalid BIP-84 path: {e}"))?;
            let xprv = root
                .derive_priv(&secp, &path)
                .map_err(|e| format!("BIP-32 derivation failed: {e}"))?;
            let sk = xprv.private_key;
            let pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk);
            let cpk = CompressedPublicKey(pk);
            let addr = Address::p2wpkh(&cpk, network.to_bitcoin_network());
            keyring.push((addr.script_pubkey(), sk, cpk));
        }
    }

    let mut tx = psbt.unsigned_tx.clone();
    let mut total_in: u64 = 0;

    for idx in 0..psbt.inputs.len() {
        let wu = psbt.inputs[idx]
            .witness_utxo
            .clone()
            .ok_or_else(|| format!("PSBT input #{idx} is missing witness_utxo required for SegWit signing."))?;
        total_in = total_in
            .checked_add(wu.value.to_sat())
            .ok_or_else(|| "PSBT input value overflow.".to_string())?;

        let matched = keyring
            .iter()
            .find(|(spk, _, _)| *spk == wu.script_pubkey)
            .ok_or_else(|| {
                format!(
                    "PSBT input #{idx} script does not match any BIP-84 receive/change key (0..19) in the unlocked .vault."
                )
            })?;
        let (script_code, sk, cpk) = matched;

        let sighash = {
            let mut cache = SighashCache::new(&tx);
            cache
                .p2wpkh_signature_hash(
                    idx,
                    script_code,
                    wu.value,
                    EcdsaSighashType::All,
                )
                .map_err(|e| format!("BIP-143 sighash error on input {idx}: {e}"))?
        };
        let msg = Message::from_digest(sighash.to_byte_array());
        let raw_sig = secp.sign_ecdsa(&msg, sk);
        let btc_sig = BtcEcdsaSig::sighash_all(raw_sig);
        let witness = Witness::p2wpkh(&btc_sig, &cpk.0);

        tx.input[idx].witness = witness.clone();
        psbt.inputs[idx]
            .partial_sigs
            .insert(bitcoin::PublicKey::new(cpk.0), btc_sig);
        psbt.inputs[idx].final_script_witness = Some(witness);
    }

    let total_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    let fee_sats = total_in
        .checked_sub(total_out)
        .ok_or_else(|| "Invalid PSBT: outputs exceed inputs.".to_string())?;
    let change_sats = tx
        .output
        .iter()
        .filter(|o| keyring.iter().any(|(spk, _, _)| *spk == o.script_pubkey))
        .map(|o| o.value.to_sat())
        .sum();

    let raw_tx_hex = serialize_hex(&tx);
    let txid = tx.compute_txid().to_string();
    let vbytes = tx.vsize();
    let signed_psbt_b64 = psbt.to_string();

    Ok(SignedTxPackage {
        txid,
        raw_tx_hex,
        vbytes,
        fee_sats,
        change_sats,
        psbt_base64: signed_psbt_b64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BIP84_TEST_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn builds_and_parses_real_bip174_psbt_and_signs_p2wpkh() {
        let utxos = vec![UtxoInput {
            txid_hex: "1111111111111111111111111111111111111111111111111111111111111111".into(),
            vout: 0,
            value_sats: 100_000,
            address_index: 0,
        }];
        let dest = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";

        let pkg = sign_p2wpkh_psbt_and_finalize(
            BIP84_TEST_MNEMONIC,
            BtcNetwork::Mainnet,
            &utxos,
            dest,
            50_000,
            10,
        )
        .expect("sign mainnet tx");

        // Verify valid BIP-174 Base64 PSBT round-trip parse
        assert!(pkg.psbt_base64.starts_with("cHNidP8"));
        let parsed = Psbt::from_str(&pkg.psbt_base64).expect("parse BIP-174 PSBT");
        assert_eq!(parsed.inputs.len(), 1);
        assert_eq!(parsed.unsigned_tx.output.len(), 2);

        // Verify finalized SegWit tx hex has valid txid, witness, and exact change math
        assert_eq!(pkg.txid.len(), 64);
        assert!(pkg.raw_tx_hex.len() > 200);
        assert_eq!(pkg.fee_sats + pkg.change_sats + 50_000, 100_000);
        assert!(pkg.vbytes >= 110 && pkg.vbytes <= 180);
    }

    #[test]
    fn rejects_network_mismatch_and_insufficient_funds() {
        let utxos = vec![UtxoInput {
            txid_hex: "2222222222222222222222222222222222222222222222222222222222222222".into(),
            vout: 1,
            value_sats: 10_000,
            address_index: 0,
        }];

        // Mainnet bc1q address must be rejected when signing on Testnet
        let net_err = build_real_bip174_psbt(
            BIP84_TEST_MNEMONIC,
            BtcNetwork::Testnet,
            &utxos,
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
            5_000,
            5,
        );
        assert!(net_err.is_err());

        // Insufficient balance must be rejected cleanly
        let bal_err = select_utxos_and_fee(&utxos, 9_900, 10);
        assert!(bal_err.is_err());
    }

    #[test]
    fn imported_psbt_signer_rejects_foreign_wallet_inputs() {
        let utxos = vec![UtxoInput {
            txid_hex: "3333333333333333333333333333333333333333333333333333333333333333".into(),
            vout: 0,
            value_sats: 100_000,
            address_index: 0,
        }];
        let (psbt, _, _, _) = build_real_bip174_psbt(
            BIP84_TEST_MNEMONIC,
            BtcNetwork::Mainnet,
            &utxos,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            40_000,
            5,
        )
        .expect("build psbt");
        let foreign_mnemonic =
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
        let err = sign_imported_bip174_psbt(&psbt.to_string(), foreign_mnemonic, BtcNetwork::Mainnet);
        assert!(err.is_err());
    }
}
