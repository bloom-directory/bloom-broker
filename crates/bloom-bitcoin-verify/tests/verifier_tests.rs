use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash as _;
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Witness,
};
use bloom_bitcoin_verify::{
    BitcoinTransferEvidence, MAX_FEE_RATE_SAT_VB, MAX_FEE_SATS, MIN_FEE_RATE_SAT_VB, VerifyError,
    verify_native_transfer,
};

fn test_pubkey() -> [u8; 33] {
    // Official BIP-84 vector pubkey for m/84'/0'/0'/0/0
    hex::decode("0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c")
        .unwrap()
        .try_into()
        .unwrap()
}

fn sender_address() -> String {
    let pk = CompressedPublicKey::from_slice(&test_pubkey()).unwrap();
    Address::p2wpkh(&pk, Network::Bitcoin).to_string()
}

fn other_address() -> String {
    // Official BIP-84 vector m/84'/0'/0'/0/1
    "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el".to_owned()
}

fn third_address() -> String {
    // Official BIP-84 vector m/84'/0'/0'/1/0
    "bc1qggnasd834t54yulsep6fta8lpjekv4zj6gv5rf".to_owned()
}

fn funding_tx(tag: u32, script_pubkey: ScriptBuf, value_sats: u64) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(tag),
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value_sats),
            script_pubkey,
        }],
    }
}

fn compute_hashes(tx: &Transaction, input_values: &[u64]) -> Vec<[u8; 32]> {
    let signer_pk = CompressedPublicKey::from_slice(&test_pubkey()).unwrap();
    let script = ScriptBuf::new_p2wpkh(&signer_pk.wpubkey_hash());
    let mut cache = SighashCache::new(tx);
    input_values
        .iter()
        .enumerate()
        .map(|(i, &val)| {
            cache
                .p2wpkh_signature_hash(i, &script, Amount::from_sat(val), EcdsaSighashType::All)
                .unwrap()
                .to_byte_array()
        })
        .collect()
}

fn build_tx_and_evidence(
    inputs: Vec<(u32, u64)>,
    outputs: Vec<(ScriptBuf, u64)>,
) -> (Transaction, Vec<Transaction>, Vec<[u8; 32]>, Vec<u8>) {
    let signer_pk = CompressedPublicKey::from_slice(&test_pubkey()).unwrap();
    let own_script = ScriptBuf::new_p2wpkh(&signer_pk.wpubkey_hash());
    let prev_txs: Vec<Transaction> = inputs
        .iter()
        .map(|(tag, val)| funding_tx(*tag, own_script.clone(), *val))
        .collect();
    let tx_inputs: Vec<TxIn> = prev_txs
        .iter()
        .map(|prev| TxIn {
            previous_output: OutPoint {
                txid: prev.compute_txid(),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        })
        .collect();
    let tx_outputs: Vec<TxOut> = outputs
        .into_iter()
        .map(|(script_pubkey, value)| TxOut {
            value: Amount::from_sat(value),
            script_pubkey,
        })
        .collect();
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: tx_inputs,
        output: tx_outputs,
    };
    let values: Vec<u64> = inputs.iter().map(|(_, v)| *v).collect();
    let hashes = compute_hashes(&tx, &values);
    let evidence = BitcoinTransferEvidence {
        unsigned_tx_hex: serialize_hex(&tx),
        prev_txs_hex: prev_txs.iter().map(serialize_hex).collect(),
    };
    let bytes = serde_json::to_vec(&evidence).unwrap();
    (tx, prev_txs, hashes, bytes)
}

fn addr_script(addr: &str) -> ScriptBuf {
    Address::from_str(addr)
        .unwrap()
        .assume_checked()
        .script_pubkey()
}

#[test]
fn verifies_valid_p2wpkh_transfer_with_change() {
    let dest = other_address();
    let (_, _, hashes, evidence) = build_tx_and_evidence(
        vec![(1, 200_000)],
        vec![
            (addr_script(&dest), 120_000),
            (addr_script(&sender_address()), 78_000),
        ],
    );
    let verified = verify_native_transfer(
        &evidence,
        test_pubkey(),
        &dest,
        120_000,
        2_000,
        &hashes,
        None,
    )
    .unwrap();
    assert_eq!(
        verified.sender_address,
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    );
    assert_eq!(verified.destination, dest);
    assert_eq!(verified.amount_sats, 120_000);
    assert_eq!(verified.change_sats, 78_000);
    assert_eq!(verified.fee_sats, 2_000);
    assert_eq!(verified.input_count, 1);
}

#[test]
fn verifies_self_transfer_with_change() {
    let self_addr = sender_address();
    let (_, _, hashes, evidence) = build_tx_and_evidence(
        vec![(2, 200_000)],
        vec![
            (addr_script(&self_addr), 100_000),
            (addr_script(&self_addr), 98_000),
        ],
    );
    let verified = verify_native_transfer(
        &evidence,
        test_pubkey(),
        &self_addr,
        100_000,
        2_000,
        &hashes,
        None,
    )
    .unwrap();
    assert_eq!(verified.amount_sats, 100_000);
    assert_eq!(verified.change_sats, 98_000);
    assert_eq!(verified.fee_sats, 2_000);
}

#[test]
fn rejects_undeclared_recipient_output() {
    let dest = other_address();
    let attacker = third_address();
    let (_, _, hashes, evidence) = build_tx_and_evidence(
        vec![(3, 200_000)],
        vec![
            (addr_script(&dest), 120_000),
            (addr_script(&attacker), 78_000),
        ],
    );
    let err = verify_native_transfer(
        &evidence,
        test_pubkey(),
        &dest,
        120_000,
        2_000,
        &hashes,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, VerifyError::UnexpectedOutputs(_)));
}

#[test]
fn rejects_destination_amount_mismatch() {
    let dest = other_address();
    let (_, _, hashes, evidence) = build_tx_and_evidence(
        vec![(4, 200_000)],
        vec![
            (addr_script(&dest), 121_000),
            (addr_script(&sender_address()), 77_000),
        ],
    );
    let err = verify_native_transfer(
        &evidence,
        test_pubkey(),
        &dest,
        120_000,
        2_000,
        &hashes,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, VerifyError::UnexpectedOutputs(_)));
}

#[test]
fn rejects_duplicate_destination_and_two_change_outputs() {
    let dest = other_address();
    let (_, _, hashes, evidence) = build_tx_and_evidence(
        vec![(5, 200_000)],
        vec![(addr_script(&dest), 100_000), (addr_script(&dest), 98_000)],
    );
    let err = verify_native_transfer(
        &evidence,
        test_pubkey(),
        &dest,
        100_000,
        2_000,
        &hashes,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, VerifyError::UnexpectedOutputs(_)));
}

#[test]
fn rejects_foreign_input_script() {
    let dest = other_address();
    let foreign_prev = funding_tx(6, addr_script(&dest), 200_000);
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: foreign_prev.compute_txid(),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(198_000),
            script_pubkey: addr_script(&dest),
        }],
    };
    let hashes = compute_hashes(&tx, &[200_000]);
    let evidence = serde_json::to_vec(&BitcoinTransferEvidence {
        unsigned_tx_hex: serialize_hex(&tx),
        prev_txs_hex: vec![serialize_hex(&foreign_prev)],
    })
    .unwrap();
    let err = verify_native_transfer(
        &evidence,
        test_pubkey(),
        &dest,
        198_000,
        2_000,
        &hashes,
        None,
    )
    .unwrap_err();
    assert_eq!(err, VerifyError::InputScriptMismatch(0));
}

#[test]
fn rejects_declared_fee_mismatch() {
    let dest = other_address();
    let (_, _, hashes, evidence) = build_tx_and_evidence(
        vec![(7, 200_000)],
        vec![
            (addr_script(&dest), 120_000),
            (addr_script(&sender_address()), 78_000),
        ],
    );
    let err = verify_native_transfer(
        &evidence,
        test_pubkey(),
        &dest,
        120_000,
        1_500,
        &hashes,
        None,
    )
    .unwrap_err();
    assert_eq!(
        err,
        VerifyError::FeeMismatch {
            declared: 1_500,
            computed: 2_000,
        }
    );
}

#[test]
fn rejects_fee_above_hard_ceiling() {
    let dest = other_address();
    // 32 inputs (~2,218 vB) with fee > MAX_FEE_SATS (1,000,000) but <= 500 sat/vB
    let inputs: Vec<(u32, u64)> = (1..=32).map(|i| (100 + i, 100_000)).collect();
    let total_in = 32 * 100_000u64;
    let fee = MAX_FEE_SATS + 1;
    let amount = total_in - fee;
    let (_, _, hashes, evidence) =
        build_tx_and_evidence(inputs, vec![(addr_script(&dest), amount)]);
    let err = verify_native_transfer(&evidence, test_pubkey(), &dest, amount, fee, &hashes, None)
        .unwrap_err();
    assert_eq!(err, VerifyError::FeeExceedsCeiling { fee_sats: fee });
}

#[test]
fn rejects_duplicate_outpoint_non_empty_witness_and_unused_prev_tx() {
    let dest = other_address();
    let signer_pk = CompressedPublicKey::from_slice(&test_pubkey()).unwrap();
    let own_script = ScriptBuf::new_p2wpkh(&signer_pk.wpubkey_hash());
    let prev = funding_tx(8, own_script.clone(), 100_000);
    let unused = funding_tx(9, own_script, 100_000);

    // Duplicate outpoint
    let dup_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint {
                    txid: prev.compute_txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: OutPoint {
                    txid: prev.compute_txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(198_000),
            script_pubkey: addr_script(&dest),
        }],
    };
    let dup_hashes = compute_hashes(&dup_tx, &[100_000, 100_000]);
    let dup_ev = serde_json::to_vec(&BitcoinTransferEvidence {
        unsigned_tx_hex: serialize_hex(&dup_tx),
        prev_txs_hex: vec![serialize_hex(&prev)],
    })
    .unwrap();
    assert_eq!(
        verify_native_transfer(
            &dup_ev,
            test_pubkey(),
            &dest,
            198_000,
            2_000,
            &dup_hashes,
            None
        )
        .unwrap_err(),
        VerifyError::DuplicateInputOutpoint
    );

    // Non-empty witness
    let mut wit = Witness::new();
    wit.push([0x01]);
    let wit_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: prev.compute_txid(),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: wit,
        }],
        output: vec![TxOut {
            value: Amount::from_sat(98_000),
            script_pubkey: addr_script(&dest),
        }],
    };
    let wit_hashes = compute_hashes(&wit_tx, &[100_000]);
    let wit_ev = serde_json::to_vec(&BitcoinTransferEvidence {
        unsigned_tx_hex: serialize_hex(&wit_tx),
        prev_txs_hex: vec![serialize_hex(&prev)],
    })
    .unwrap();
    assert_eq!(
        verify_native_transfer(
            &wit_ev,
            test_pubkey(),
            &dest,
            98_000,
            2_000,
            &wit_hashes,
            None
        )
        .unwrap_err(),
        VerifyError::NonEmptyInputScriptOrWitness(0)
    );

    // Unused prev_tx (2 inputs? no, 2 prev_txs for 2 inputs where 1 prev_tx is unused -> use 2 inputs from same prev + 1 unused? No, 1 input + 2 prev_txs triggers InvalidPrevTxCount; 2 inputs from prev1 (vout 0 & 1) + unused prev2 triggers UnusedPrevTx)
    let mut prev_two = prev.clone();
    prev_two.output.push(TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: addr_script(&sender_address()),
    });
    let two_in_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint {
                    txid: prev_two.compute_txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: OutPoint {
                    txid: prev_two.compute_txid(),
                    vout: 1,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(198_000),
            script_pubkey: addr_script(&dest),
        }],
    };
    let two_hashes = compute_hashes(&two_in_tx, &[100_000, 100_000]);
    let unused_ev = serde_json::to_vec(&BitcoinTransferEvidence {
        unsigned_tx_hex: serialize_hex(&two_in_tx),
        prev_txs_hex: vec![serialize_hex(&prev_two), serialize_hex(&unused)],
    })
    .unwrap();
    assert_eq!(
        verify_native_transfer(
            &unused_ev,
            test_pubkey(),
            &dest,
            198_000,
            2_000,
            &two_hashes,
            None,
        )
        .unwrap_err(),
        VerifyError::UnusedPrevTx
    );
}

#[test]
fn rejects_non_standard_version_locktime_and_sequence() {
    let dest = other_address();
    let (base_tx, prev_txs, _, _) =
        build_tx_and_evidence(vec![(10, 200_000)], vec![(addr_script(&dest), 198_000)]);

    // Version 1
    let mut bad_ver = base_tx.clone();
    bad_ver.version = Version::ONE;
    let h = compute_hashes(&bad_ver, &[200_000]);
    let ev = serde_json::to_vec(&BitcoinTransferEvidence {
        unsigned_tx_hex: serialize_hex(&bad_ver),
        prev_txs_hex: prev_txs.iter().map(serialize_hex).collect(),
    })
    .unwrap();
    assert_eq!(
        verify_native_transfer(&ev, test_pubkey(), &dest, 198_000, 2_000, &h, None).unwrap_err(),
        VerifyError::InvalidVersion(1)
    );

    // Non-zero lock_time
    let mut bad_lt = base_tx.clone();
    bad_lt.lock_time = LockTime::from_consensus(900_000);
    let h = compute_hashes(&bad_lt, &[200_000]);
    let ev = serde_json::to_vec(&BitcoinTransferEvidence {
        unsigned_tx_hex: serialize_hex(&bad_lt),
        prev_txs_hex: prev_txs.iter().map(serialize_hex).collect(),
    })
    .unwrap();
    assert_eq!(
        verify_native_transfer(&ev, test_pubkey(), &dest, 198_000, 2_000, &h, None).unwrap_err(),
        VerifyError::NonZeroLockTime(900_000)
    );

    // Non-RBF sequence
    let mut bad_seq = base_tx;
    bad_seq.input[0].sequence = Sequence::MAX;
    let h = compute_hashes(&bad_seq, &[200_000]);
    let ev = serde_json::to_vec(&BitcoinTransferEvidence {
        unsigned_tx_hex: serialize_hex(&bad_seq),
        prev_txs_hex: prev_txs.iter().map(serialize_hex).collect(),
    })
    .unwrap();
    assert_eq!(
        verify_native_transfer(&ev, test_pubkey(), &dest, 198_000, 2_000, &h, None).unwrap_err(),
        VerifyError::UnexpectedSequence {
            index: 0,
            sequence: 0xffffffff,
        }
    );
}

#[test]
fn allows_32_input_sweep_and_rejects_33_inputs() {
    let dest = other_address();
    let inputs_32: Vec<(u32, u64)> = (1..=32).map(|i| (200 + i, 50_000)).collect();
    let (_, _, hashes_32, ev_32) =
        build_tx_and_evidence(inputs_32, vec![(addr_script(&dest), 32 * 50_000 - 25_000)]);
    let verified = verify_native_transfer(
        &ev_32,
        test_pubkey(),
        &dest,
        32 * 50_000 - 25_000,
        25_000,
        &hashes_32,
        None,
    )
    .unwrap();
    assert_eq!(verified.input_count, 32);

    let inputs_33: Vec<(u32, u64)> = (1..=33).map(|i| (300 + i, 50_000)).collect();
    let (_, _, hashes_33, ev_33) =
        build_tx_and_evidence(inputs_33, vec![(addr_script(&dest), 33 * 50_000 - 25_000)]);
    assert_eq!(
        verify_native_transfer(
            &ev_33,
            test_pubkey(),
            &dest,
            33 * 50_000 - 25_000,
            25_000,
            &hashes_33,
            None,
        )
        .unwrap_err(),
        VerifyError::InvalidInputCount(33)
    );
}

#[test]
fn rejects_inflated_prevout_value_as_missing_prev_tx() {
    let dest = other_address();
    let (tx, mut prev_txs, hashes, _) = build_tx_and_evidence(
        vec![(401, 200_000)],
        vec![
            (addr_script(&dest), 120_000),
            (addr_script(&sender_address()), 78_000),
        ],
    );
    // Tamper with the previous transaction output value; its computed txid
    // changes, so lookup by outpoint txid must fail closed with MissingPrevTx.
    prev_txs[0].output[0].value = Amount::from_sat(500_000);
    let evidence = serde_json::to_vec(&BitcoinTransferEvidence {
        unsigned_tx_hex: serialize_hex(&tx),
        prev_txs_hex: prev_txs.iter().map(serialize_hex).collect(),
    })
    .unwrap();
    let err = verify_native_transfer(
        &evidence,
        test_pubkey(),
        &dest,
        120_000,
        2_000,
        &hashes,
        None,
    )
    .unwrap_err();
    assert_eq!(err, VerifyError::MissingPrevTx(0));
}

#[test]
fn rejects_sighashes_from_another_transaction() {
    let dest = other_address();
    let (_, _, _, evidence) = build_tx_and_evidence(
        vec![(402, 200_000)],
        vec![
            (addr_script(&dest), 120_000),
            (addr_script(&sender_address()), 78_000),
        ],
    );
    let (_, _, other_hashes, _) = build_tx_and_evidence(
        vec![(403, 200_000)],
        vec![
            (addr_script(&third_address()), 120_000),
            (addr_script(&sender_address()), 78_000),
        ],
    );
    let err = verify_native_transfer(
        &evidence,
        test_pubkey(),
        &dest,
        120_000,
        2_000,
        &other_hashes,
        None,
    )
    .unwrap_err();
    assert_eq!(err, VerifyError::SighashMismatch(0));
}

#[test]
fn enforces_fee_rate_bounds_at_1_and_500_sat_vb() {
    let dest = other_address();
    // 1-input, 2-output P2WPKH tx: base = 113 bytes, weight = 4*113 + 2 + 108 = 562,
    // estimated_vbytes = ceil(562 / 4) = 141 vB.
    let vbytes = 141u64;
    let total_in = 500_000u64;
    let amount = 100_000u64;

    let check = |tag: u32, fee: u64| {
        let change = total_in - amount - fee;
        let (_, _, hashes, evidence) = build_tx_and_evidence(
            vec![(tag, total_in)],
            vec![
                (addr_script(&dest), amount),
                (addr_script(&sender_address()), change),
            ],
        );
        verify_native_transfer(&evidence, test_pubkey(), &dest, amount, fee, &hashes, None)
    };

    // Exact lower bound (1 sat/vB) passes; 1 sat below fails.
    let min_fee = vbytes * MIN_FEE_RATE_SAT_VB;
    let verified_min = check(501, min_fee).unwrap();
    assert_eq!(verified_min.estimated_vbytes, vbytes);
    assert_eq!(
        check(502, min_fee - 1).unwrap_err(),
        VerifyError::FeeRateOutOfBounds {
            fee_sats: min_fee - 1,
            vbytes,
        }
    );

    // Exact upper bound (500 sat/vB) passes; 1 sat above fails.
    let max_fee = vbytes * MAX_FEE_RATE_SAT_VB;
    let verified_max = check(503, max_fee).unwrap();
    assert_eq!(verified_max.estimated_vbytes, vbytes);
    assert_eq!(
        check(504, max_fee + 1).unwrap_err(),
        VerifyError::FeeRateOutOfBounds {
            fee_sats: max_fee + 1,
            vbytes,
        }
    );
}

#[test]
fn rejects_dust_output_at_293_sats_and_accepts_294_sats() {
    let dest = other_address();
    let total_in = 200_000u64;
    let fee = 2_000u64;

    // P2WPKH dust threshold is 294 sats: 293 fails, 294 passes.
    let (_, _, hashes_293, ev_293) = build_tx_and_evidence(
        vec![(505, total_in)],
        vec![
            (addr_script(&dest), 293),
            (addr_script(&sender_address()), total_in - fee - 293),
        ],
    );
    assert_eq!(
        verify_native_transfer(&ev_293, test_pubkey(), &dest, 293, fee, &hashes_293, None)
            .unwrap_err(),
        VerifyError::DustOutput {
            index: 0,
            value: 293,
            dust: 294,
        }
    );

    let (_, _, hashes_294, ev_294) = build_tx_and_evidence(
        vec![(506, total_in)],
        vec![
            (addr_script(&dest), 294),
            (addr_script(&sender_address()), total_in - fee - 294),
        ],
    );
    let verified =
        verify_native_transfer(&ev_294, test_pubkey(), &dest, 294, fee, &hashes_294, None).unwrap();
    assert_eq!(verified.amount_sats, 294);
}

#[test]
fn rejects_invalid_prev_out_index() {
    let dest = other_address();
    let signer_pk = CompressedPublicKey::from_slice(&test_pubkey()).unwrap();
    let own_script = ScriptBuf::new_p2wpkh(&signer_pk.wpubkey_hash());
    let prev = funding_tx(507, own_script, 200_000);
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: prev.compute_txid(),
                vout: 1, // prev only has output 0
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(198_000),
            script_pubkey: addr_script(&dest),
        }],
    };
    let hashes = compute_hashes(&tx, &[200_000]);
    let evidence = serde_json::to_vec(&BitcoinTransferEvidence {
        unsigned_tx_hex: serialize_hex(&tx),
        prev_txs_hex: vec![serialize_hex(&prev)],
    })
    .unwrap();
    assert_eq!(
        verify_native_transfer(
            &evidence,
            test_pubkey(),
            &dest,
            198_000,
            2_000,
            &hashes,
            None,
        )
        .unwrap_err(),
        VerifyError::InvalidPrevOutIndex { index: 0, vout: 1 }
    );
}

#[test]
fn rejects_payload_digest_mismatch() {
    let dest = other_address();
    let (_, _, hashes, evidence) = build_tx_and_evidence(
        vec![(508, 200_000)],
        vec![
            (addr_script(&dest), 120_000),
            (addr_script(&sender_address()), 78_000),
        ],
    );
    assert_eq!(
        verify_native_transfer(
            &evidence,
            test_pubkey(),
            &dest,
            120_000,
            2_000,
            &hashes,
            Some([0u8; 32]),
        )
        .unwrap_err(),
        VerifyError::PayloadDigestMismatch
    );
}

#[test]
fn rejects_non_canonical_transaction_and_prev_tx_encodings() {
    let dest = other_address();
    let (tx, prev_txs, hashes, _) = build_tx_and_evidence(
        vec![(509, 200_000)],
        vec![
            (addr_script(&dest), 120_000),
            (addr_script(&sender_address()), 78_000),
        ],
    );
    // `bitcoin` 0.32's `deserialize_hex` already rejects trailing bytes,
    // non-minimal VarInts, and empty-witness segwit encodings as decode errors;
    // `verifier.rs`'s serialize round-trip check is defense-in-depth.
    let trailing_tx = format!("{}00", serialize_hex(&tx));
    let trailing_prev = format!("{}00", serialize_hex(&prev_txs[0]));

    // Replace 1-byte input count (`01` at byte offset 4) with non-minimal VarInt (`fd0100`).
    let mut non_minimal_varint_tx = serialize_hex(&tx);
    assert_eq!(&non_minimal_varint_tx[8..10], "01");
    non_minimal_varint_tx.replace_range(8..10, "fd0100");

    for bad_tx in [trailing_tx, non_minimal_varint_tx] {
        let ev = serde_json::to_vec(&BitcoinTransferEvidence {
            unsigned_tx_hex: bad_tx,
            prev_txs_hex: prev_txs.iter().map(serialize_hex).collect(),
        })
        .unwrap();
        let err = verify_native_transfer(&ev, test_pubkey(), &dest, 120_000, 2_000, &hashes, None)
            .unwrap_err();
        assert!(
            matches!(
                err,
                VerifyError::MalformedTransaction(_) | VerifyError::NonCanonicalTransaction
            ),
            "unexpected error for non-canonical tx: {err:?}"
        );
    }

    let ev = serde_json::to_vec(&BitcoinTransferEvidence {
        unsigned_tx_hex: serialize_hex(&tx),
        prev_txs_hex: vec![trailing_prev],
    })
    .unwrap();
    let err = verify_native_transfer(&ev, test_pubkey(), &dest, 120_000, 2_000, &hashes, None)
        .unwrap_err();
    assert!(
        matches!(
            err,
            VerifyError::MalformedPrevTx { index: 0, .. } | VerifyError::NonCanonicalPrevTx(0)
        ),
        "unexpected error for non-canonical prev_tx: {err:?}"
    );
}

#[test]
fn rejects_evidence_exceeding_wire_limit() {
    let dest = other_address();
    let oversized = vec![b' '; bloom_bitcoin_verify::MAX_EVIDENCE_BYTES + 1];
    let err = verify_native_transfer(
        &oversized,
        test_pubkey(),
        &dest,
        120_000,
        2_000,
        &[[0u8; 32]],
        None,
    )
    .unwrap_err();
    assert_eq!(
        err,
        VerifyError::EvidenceTooLarge {
            bytes: bloom_bitcoin_verify::MAX_EVIDENCE_BYTES + 1
        }
    );
}
