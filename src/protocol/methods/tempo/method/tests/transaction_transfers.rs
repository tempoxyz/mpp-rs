use super::*;

#[test]
fn test_transfer_selector() {
    // transfer(address,uint256) = 0xa9059cbb
    assert_eq!(TRANSFER_SELECTOR, [0xa9, 0x05, 0x9c, 0xbb]);
}

#[test]
fn test_transfer_with_memo_selector() {
    // transferWithMemo(address,uint256,bytes32) = 0x95777d59
    assert_eq!(TRANSFER_WITH_MEMO_SELECTOR, [0x95, 0x77, 0x7d, 0x59]);
}

#[test]
fn test_calldata_length_constants() {
    // Verify the expected calldata lengths match ABI encoding
    // transfer(address,uint256): 4 + 32 + 32 = 68
    // transferWithMemo(address,uint256,bytes32): 4 + 32 + 32 + 32 = 100
    const TRANSFER_CALLDATA_LEN: usize = 4 + 32 + 32;
    const TRANSFER_WITH_MEMO_CALLDATA_LEN: usize = 4 + 32 + 32 + 32;

    assert_eq!(TRANSFER_CALLDATA_LEN, 68);
    assert_eq!(TRANSFER_WITH_MEMO_CALLDATA_LEN, 100);
}

#[test]
fn test_selector_parsing_short_input() {
    // Ensure short inputs don't panic - test with various short lengths
    let short_inputs: Vec<&[u8]> = vec![&[], &[0xa9], &[0xa9, 0x05], &[0xa9, 0x05, 0x9c]];

    for input in short_inputs {
        // This mimics the parsing logic - should not panic
        if input.len() >= 4 {
            let _selector: [u8; 4] = input[..4].try_into().unwrap_or([0; 4]);
        }
    }
}

#[test]
fn test_validate_transaction_transfers_rejects_unexpected_fee_payer_calls() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let expected = vec![Transfer {
        amount: U256::from(100u64),
        recipient,
        memo: None,
    }];

    let tx_bytes = encode_signed_tx(
        vec![
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(currency),
                value: U256::ZERO,
                input: make_transfer_input(recipient, U256::from(100u64)),
            },
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(Address::repeat_byte(0x44)),
                value: U256::ZERO,
                input: Bytes::from(vec![0u8; 4]),
            },
        ],
        MAX_FEE_PAYER_GAS_LIMIT,
    );

    let error = method
        .validate_transaction_transfers(&tx_bytes, currency, &expected, CHAIN_ID, true)
        .unwrap_err();

    assert!(
        error.to_string().contains("disallowed call pattern")
            || error.to_string().contains("no matching payment call")
    );
}

#[test]
fn test_validate_transaction_transfers_rejects_fee_payer_with_too_many_transfers() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let transfer = Transfer {
        amount: U256::from(100u64),
        recipient,
        memo: None,
    };
    let call = tempo_alloy::primitives::transaction::Call {
        to: TxKind::Call(currency),
        value: U256::ZERO,
        input: make_transfer_input(recipient, U256::from(100u64)),
    };
    let validate = |transfers: usize| {
        let tx_bytes = encode_signed_tx(vec![call.clone(); transfers], MAX_FEE_PAYER_GAS_LIMIT);
        let expected = vec![transfer.clone(); transfers];
        method.validate_transaction_transfers(&tx_bytes, currency, &expected, CHAIN_ID, true)
    };

    validate(11).unwrap();
    let error = validate(12).unwrap_err();
    assert!(
        error.to_string().contains("disallowed call pattern"),
        "{error}"
    );
}

#[test]
fn test_validate_transaction_transfers_accepts_fee_payer_approve_swap_prefix() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let token_in = Address::repeat_byte(0x11);
    let expected = vec![Transfer {
        amount: U256::from(100u64),
        recipient,
        memo: None,
    }];

    let tx_bytes = encode_signed_tx(
        vec![
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(token_in),
                value: U256::ZERO,
                input: make_approve_input(STABLECOIN_DEX_ADDRESS, U256::from(100u64)),
            },
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(STABLECOIN_DEX_ADDRESS),
                value: U256::ZERO,
                input: make_swap_input(token_in, currency, 100),
            },
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(currency),
                value: U256::ZERO,
                input: make_transfer_input(recipient, U256::from(100u64)),
            },
        ],
        MAX_FEE_PAYER_GAS_LIMIT,
    );

    method
        .validate_transaction_transfers(&tx_bytes, currency, &expected, CHAIN_ID, true)
        .unwrap();
}

#[test]
fn test_validate_transaction_transfers_rejects_noncanonical_sponsored_swap() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();
    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let token_in = Address::repeat_byte(0x11);
    let expected = vec![Transfer {
        amount: U256::from(100u64),
        recipient,
        memo: None,
    }];
    let canonical = make_swap_input(token_in, currency, 100).to_vec();
    let mut padded_address = canonical.clone();
    padded_address[4] = 1;
    let mut padded_amount = canonical.clone();
    padded_amount[68] = 1;
    let cases = [
        ("canonical", canonical.clone(), true),
        (
            "truncated",
            canonical[..canonical.len() - 1].to_vec(),
            false,
        ),
        (
            "one trailing byte",
            [canonical.clone(), vec![0]].concat(),
            false,
        ),
        (
            "trailing word",
            [canonical.clone(), vec![0xff; 32]].concat(),
            false,
        ),
        (
            "large trailing data",
            [canonical, vec![0xff; 16_384]].concat(),
            false,
        ),
        ("noncanonical address", padded_address, false),
        ("noncanonical amount", padded_amount, false),
    ];
    for (name, input, accepted) in cases {
        let tx_bytes = encode_signed_tx(
            vec![
                tempo_alloy::primitives::transaction::Call {
                    to: TxKind::Call(token_in),
                    value: U256::ZERO,
                    input: make_approve_input(STABLECOIN_DEX_ADDRESS, U256::from(100u64)),
                },
                tempo_alloy::primitives::transaction::Call {
                    to: TxKind::Call(STABLECOIN_DEX_ADDRESS),
                    value: U256::ZERO,
                    input: Bytes::from(input),
                },
                tempo_alloy::primitives::transaction::Call {
                    to: TxKind::Call(currency),
                    value: U256::ZERO,
                    input: make_transfer_input(recipient, U256::from(100u64)),
                },
            ],
            MAX_FEE_PAYER_GAS_LIMIT,
        );
        let result =
            method.validate_transaction_transfers(&tx_bytes, currency, &expected, CHAIN_ID, true);
        assert_eq!(result.is_ok(), accepted, "{name}: {result:?}");
    }
}

#[test]
fn test_validate_transaction_transfers_accepts_exact_machine_token_route() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();
    let currency = Address::repeat_byte(0x20);
    let expected = vec![Transfer {
        amount: U256::from(100u64),
        recipient: Address::repeat_byte(0x33),
        memo: Some([0xab; 32]),
    }];
    let route = super::super::super::machine_token::route(CHAIN_ID, currency, &expected).unwrap();
    let tx_bytes = encode_signed_tx(route.calls.to_vec(), MAX_FEE_PAYER_GAS_LIMIT);

    let settlement_sender = method
        .validate_transaction_transfers_with_machine_token(
            &tx_bytes,
            currency,
            &expected,
            CHAIN_ID,
            TransactionValidationOptions {
                require_exact_calls: true,
                machine_token_enabled: true,
                challenge_binding: None,
                bound_memo_optional: false,
            },
        )
        .unwrap();
    assert_eq!(settlement_sender, Some(route.settlement_sender));

    assert!(method
        .validate_transaction_transfers_with_machine_token(
            &tx_bytes,
            currency,
            &expected,
            CHAIN_ID,
            TransactionValidationOptions {
                require_exact_calls: true,
                ..Default::default()
            },
        )
        .is_err());
}

#[test]
fn test_validate_transaction_transfers_checks_challenge_bound_memo() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();
    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let amount = U256::from(100u64);
    let bound = attribution::encode("challenge-123", "api.example.com", None);
    let cases = [
        ("matching challenge", Some(bound), true),
        (
            "wrong challenge",
            Some(attribution::encode(
                "challenge-456",
                "api.example.com",
                None,
            )),
            false,
        ),
        (
            "wrong realm",
            Some(attribution::encode(
                "challenge-123",
                "other.example.com",
                None,
            )),
            false,
        ),
        ("non-MPP memo", Some([0xab; 32]), false),
        ("plain transfer", None, false),
    ];

    for require_exact_calls in [false, true] {
        for (name, memo, should_accept) in cases {
            for split in [false, true] {
                for reverse in [false, true] {
                    let mut expected = vec![Transfer {
                        amount,
                        recipient,
                        memo: None,
                    }];
                    let input = match memo {
                        Some(memo) => make_transfer_with_memo_input(recipient, amount, memo),
                        None => make_transfer_input(recipient, amount),
                    };
                    let mut calls = vec![tempo_alloy::primitives::transaction::Call {
                        to: TxKind::Call(currency),
                        value: U256::ZERO,
                        input,
                    }];
                    if split {
                        let split_recipient = Address::repeat_byte(0x44);
                        expected.push(Transfer {
                            amount,
                            recipient: split_recipient,
                            memo: Some([0xcd; 32]),
                        });
                        calls.push(tempo_alloy::primitives::transaction::Call {
                            to: TxKind::Call(currency),
                            value: U256::ZERO,
                            input: make_transfer_with_memo_input(
                                split_recipient,
                                amount,
                                [0xcd; 32],
                            ),
                        });
                    }
                    if reverse {
                        calls.reverse();
                    }
                    let tx_bytes = encode_signed_tx(calls, MAX_FEE_PAYER_GAS_LIMIT);
                    let result = method.validate_transaction_transfers_with_machine_token(
                        &tx_bytes,
                        currency,
                        &expected,
                        CHAIN_ID,
                        TransactionValidationOptions {
                            require_exact_calls,
                            challenge_binding: Some(("challenge-123", "api.example.com")),
                            ..Default::default()
                        },
                    );
                    assert_eq!(result.is_ok(), should_accept,
                        "case: {name}, exact: {require_exact_calls}, split: {split}, reverse: {reverse}");
                    if let Err(error) = result {
                        assert!(
                            error
                                .to_string()
                                .contains("memo is not bound to this challenge"),
                            "case: {name}; unexpected error: {error}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn test_validate_transaction_transfers_rejects_conflicting_attribution() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();
    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let split_recipient = Address::repeat_byte(0x44);
    let amount = U256::from(100u64);
    let realm = "api.example.com";
    // One transaction paying the primary transfer of `challenge-456` and
    // the split of `challenge-123`.
    let calls = vec![
        tempo_alloy::primitives::transaction::Call {
            to: TxKind::Call(currency),
            value: U256::ZERO,
            input: make_transfer_with_memo_input(
                recipient,
                amount,
                attribution::encode("challenge-456", realm, None),
            ),
        },
        tempo_alloy::primitives::transaction::Call {
            to: TxKind::Call(currency),
            value: U256::ZERO,
            input: make_transfer_with_memo_input(
                split_recipient,
                amount,
                attribution::encode("challenge-123", realm, None),
            ),
        },
    ];
    let primary = Transfer {
        amount,
        recipient,
        memo: None,
    };
    let split = Transfer {
        amount,
        recipient: split_recipient,
        memo: None,
    };

    for reverse in [false, true] {
        let mut calls = calls.clone();
        if reverse {
            calls.reverse();
        }
        let tx_bytes = encode_signed_tx(calls, MAX_FEE_PAYER_GAS_LIMIT);
        let validate = |challenge_id, expected: &[Transfer], require_exact_calls| {
            method.validate_transaction_transfers_with_machine_token(
                &tx_bytes,
                currency,
                expected,
                CHAIN_ID,
                TransactionValidationOptions {
                    require_exact_calls,
                    challenge_binding: Some((challenge_id, realm)),
                    ..Default::default()
                },
            )
        };

        for require_exact_calls in [false, true] {
            let error = validate(
                "challenge-123",
                &[primary.clone(), split.clone()],
                require_exact_calls,
            )
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("memo is not bound to this challenge"),
                "unexpected error: {error}"
            );
        }
        // The unmatched split transfer does not affect the other challenge.
        assert!(validate("challenge-456", std::slice::from_ref(&primary), false).is_ok());
    }
}

#[test]
fn test_machine_token_route_checks_challenge_binding() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();
    let currency = Address::repeat_byte(0x20);
    let expected = vec![Transfer {
        amount: U256::from(100),
        recipient: Address::repeat_byte(0x33),
        memo: None,
    }];
    for (memo, should_accept) in [
        (
            attribution::encode("challenge-123", "api.example.com", None),
            true,
        ),
        (
            attribution::encode("challenge-456", "api.example.com", None),
            false,
        ),
        (
            attribution::encode("challenge-123", "other.example.com", None),
            false,
        ),
        ([0xab; 32], false),
    ] {
        let mut actual = expected.clone();
        actual[0].memo = Some(memo);
        let route = super::super::super::machine_token::route(CHAIN_ID, currency, &actual).unwrap();
        let tx_bytes = encode_signed_tx(route.calls.to_vec(), MAX_FEE_PAYER_GAS_LIMIT);
        let result = method.validate_transaction_transfers_with_machine_token(
            &tx_bytes,
            currency,
            &expected,
            CHAIN_ID,
            TransactionValidationOptions {
                require_exact_calls: true,
                machine_token_enabled: true,
                challenge_binding: Some(("challenge-123", "api.example.com")),
                bound_memo_optional: false,
            },
        );
        assert_eq!(result.is_ok(), should_accept);
        match result {
            Ok(sender) => assert_eq!(sender, Some(route.settlement_sender)),
            Err(error) => assert!(error
                .to_string()
                .contains("memo is not bound to this challenge")),
        }
    }
}

/// An unsponsored pull must carry the Challenge's attribution memo even when
/// the request sets a server memo, as in the mppx server: the server memo
/// alone does not pay.
#[test]
fn test_server_memo_does_not_disable_challenge_binding() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();
    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let amount = U256::from(100);
    for memo in [
        attribution::encode("challenge-123", "api.example.com", None),
        [0xab; 32],
    ] {
        let tx_bytes = encode_signed_tx(
            vec![tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(currency),
                value: U256::ZERO,
                input: make_transfer_with_memo_input(recipient, amount, memo),
            }],
            MAX_FEE_PAYER_GAS_LIMIT,
        );
        let request = ChargeRequest {
            amount: amount.to_string(),
            currency: format!("{currency:#x}"),
            recipient: Some(format!("{recipient:#x}")),
            method_details: Some(
                serde_json::json!({ "chainId": CHAIN_ID, "memo": alloy::hex::encode_prefixed([0xab; 32]) }),
            ),
            ..Default::default()
        };
        let result = method.validate_transaction_credential(
            &alloy::hex::encode_prefixed(&tx_bytes),
            &request,
            CHAIN_ID,
            "challenge-123",
            "api.example.com",
            None,
        );
        assert!(result.is_err());
    }
}

#[test]
fn test_validate_transaction_transfers_accepts_fee_payer_approve_swap_prefix_with_splits() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();

    let currency = Address::repeat_byte(0x20);
    let primary_recipient = Address::repeat_byte(0x33);
    let split_recipient = Address::repeat_byte(0x34);
    let token_in = Address::repeat_byte(0x11);
    let expected = vec![
        Transfer {
            amount: U256::from(90u64),
            recipient: primary_recipient,
            memo: None,
        },
        Transfer {
            amount: U256::from(10u64),
            recipient: split_recipient,
            memo: None,
        },
    ];

    let tx_bytes = encode_signed_tx(
        vec![
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(token_in),
                value: U256::ZERO,
                input: make_approve_input(STABLECOIN_DEX_ADDRESS, U256::from(100u64)),
            },
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(STABLECOIN_DEX_ADDRESS),
                value: U256::ZERO,
                input: make_swap_input(token_in, currency, 100),
            },
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(currency),
                value: U256::ZERO,
                input: make_transfer_input(primary_recipient, U256::from(90u64)),
            },
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(currency),
                value: U256::ZERO,
                input: make_transfer_input(split_recipient, U256::from(10u64)),
            },
        ],
        MAX_FEE_PAYER_GAS_LIMIT,
    );

    method
        .validate_transaction_transfers(&tx_bytes, currency, &expected, CHAIN_ID, true)
        .unwrap();
}

#[test]
fn test_validate_transaction_transfers_rejects_fee_payer_swap_without_approve() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let token_in = Address::repeat_byte(0x11);
    let expected = vec![Transfer {
        amount: U256::from(100u64),
        recipient,
        memo: None,
    }];

    let tx_bytes = encode_signed_tx(
        vec![
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(STABLECOIN_DEX_ADDRESS),
                value: U256::ZERO,
                input: make_swap_input(token_in, currency, 100),
            },
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(currency),
                value: U256::ZERO,
                input: make_transfer_input(recipient, U256::from(100u64)),
            },
        ],
        MAX_FEE_PAYER_GAS_LIMIT,
    );

    let error = method
        .validate_transaction_transfers(&tx_bytes, currency, &expected, CHAIN_ID, true)
        .unwrap_err();

    assert!(
        error.to_string().contains("disallowed call pattern")
            || error.to_string().contains("no matching payment call")
    );
}

#[test]
fn test_validate_transaction_transfers_rejects_fee_payer_wrong_approve_spender() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let token_in = Address::repeat_byte(0x11);
    let expected = vec![Transfer {
        amount: U256::from(100u64),
        recipient,
        memo: None,
    }];

    let tx_bytes = encode_signed_tx(
        vec![
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(token_in),
                value: U256::ZERO,
                input: make_approve_input(Address::repeat_byte(0x99), U256::from(100u64)),
            },
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(STABLECOIN_DEX_ADDRESS),
                value: U256::ZERO,
                input: make_swap_input(token_in, currency, 100),
            },
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(currency),
                value: U256::ZERO,
                input: make_transfer_input(recipient, U256::from(100u64)),
            },
        ],
        MAX_FEE_PAYER_GAS_LIMIT,
    );

    let error = method
        .validate_transaction_transfers(&tx_bytes, currency, &expected, CHAIN_ID, true)
        .unwrap_err();

    assert!(error.to_string().contains("approve spender is not the DEX"));
}

#[test]
fn test_validate_transaction_transfers_rejects_fee_payer_wrong_approve_target() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let token_in = Address::repeat_byte(0x11);
    let expected = vec![Transfer {
        amount: U256::from(100u64),
        recipient,
        memo: None,
    }];

    let tx_bytes = encode_signed_tx(
        vec![
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(Address::repeat_byte(0x99)),
                value: U256::ZERO,
                input: make_approve_input(STABLECOIN_DEX_ADDRESS, U256::from(100u64)),
            },
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(STABLECOIN_DEX_ADDRESS),
                value: U256::ZERO,
                input: make_swap_input(token_in, currency, 100),
            },
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(currency),
                value: U256::ZERO,
                input: make_transfer_input(recipient, U256::from(100u64)),
            },
        ],
        MAX_FEE_PAYER_GAS_LIMIT,
    );

    let error = method
        .validate_transaction_transfers(&tx_bytes, currency, &expected, CHAIN_ID, true)
        .unwrap_err();

    assert!(error
        .to_string()
        .contains("approve target is not the swap input token"));
}

#[test]
fn test_validate_transaction_transfers_rejects_fee_payer_wrong_swap_target() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let token_in = Address::repeat_byte(0x11);
    let expected = vec![Transfer {
        amount: U256::from(100u64),
        recipient,
        memo: None,
    }];

    let tx_bytes = encode_signed_tx(
        vec![
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(token_in),
                value: U256::ZERO,
                input: make_approve_input(STABLECOIN_DEX_ADDRESS, U256::from(100u64)),
            },
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(Address::repeat_byte(0x98)),
                value: U256::ZERO,
                input: make_swap_input(token_in, currency, 100),
            },
            tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(currency),
                value: U256::ZERO,
                input: make_transfer_input(recipient, U256::from(100u64)),
            },
        ],
        MAX_FEE_PAYER_GAS_LIMIT,
    );

    let error = method
        .validate_transaction_transfers(&tx_bytes, currency, &expected, CHAIN_ID, true)
        .unwrap_err();

    assert!(error.to_string().contains("swap target is not the DEX"));
}

/// The swap prefix must only acquire the charge: the approval covers
/// exactly the swap input, and the swap buys exactly the payment.
#[test]
fn test_validate_transaction_transfers_rejects_fee_payer_unbound_swap_prefix() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let split_recipient = Address::repeat_byte(0x34);
    let token_in = Address::repeat_byte(0x11);
    let expected = vec![
        Transfer {
            amount: U256::from(90u64),
            recipient,
            memo: None,
        },
        Transfer {
            amount: U256::from(10u64),
            recipient: split_recipient,
            memo: None,
        },
    ];

    let validate = |approve_amount: u64, token_out: Address, amount_out: u128| {
        let tx_bytes = encode_signed_tx(
            vec![
                tempo_alloy::primitives::transaction::Call {
                    to: TxKind::Call(token_in),
                    value: U256::ZERO,
                    input: make_approve_input(STABLECOIN_DEX_ADDRESS, U256::from(approve_amount)),
                },
                tempo_alloy::primitives::transaction::Call {
                    to: TxKind::Call(STABLECOIN_DEX_ADDRESS),
                    value: U256::ZERO,
                    input: Bytes::from(
                        IStablecoinDEX::swapExactAmountOutCall {
                            tokenIn: token_in,
                            tokenOut: token_out,
                            amountOut: amount_out,
                            maxAmountIn: 101,
                        }
                        .abi_encode(),
                    ),
                },
                tempo_alloy::primitives::transaction::Call {
                    to: TxKind::Call(currency),
                    value: U256::ZERO,
                    input: make_transfer_input(recipient, U256::from(90u64)),
                },
                tempo_alloy::primitives::transaction::Call {
                    to: TxKind::Call(currency),
                    value: U256::ZERO,
                    input: make_transfer_input(split_recipient, U256::from(10u64)),
                },
            ],
            MAX_FEE_PAYER_GAS_LIMIT,
        );
        method.validate_transaction_transfers(&tx_bytes, currency, &expected, CHAIN_ID, true)
    };

    validate(101, currency, 100).expect("bound swap prefix is accepted");

    assert!(validate(101, currency, 90).is_ok());

    for (approve_amount, token_out, amount_out, expected_error) in [
        (
            u64::MAX,
            currency,
            100,
            "approve amount does not match the swap max input",
        ),
        (
            101,
            Address::repeat_byte(0x21),
            100,
            "swap output token is not the payment currency",
        ),
        (
            101,
            currency,
            1_000,
            "swap output must be positive and no greater than the payment amount",
        ),
        (
            101,
            currency,
            0,
            "swap output must be positive and no greater than the payment amount",
        ),
    ] {
        let error = validate(approve_amount, token_out, amount_out).unwrap_err();
        assert!(
            error.to_string().contains(expected_error),
            "expected `{expected_error}`, got: {error}"
        );
    }
}

#[test]
fn test_validate_transaction_transfers_rejects_fee_payer_gas_limit_above_max() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let expected = vec![Transfer {
        amount: U256::from(100u64),
        recipient,
        memo: None,
    }];

    let tx_bytes = encode_signed_tx(
        vec![tempo_alloy::primitives::transaction::Call {
            to: TxKind::Call(currency),
            value: U256::ZERO,
            input: make_transfer_input(recipient, U256::from(100u64)),
        }],
        MAX_FEE_PAYER_GAS_LIMIT + 1,
    );

    let error = method
        .validate_transaction_transfers(&tx_bytes, currency, &expected, CHAIN_ID, true)
        .unwrap_err();

    assert!(error.to_string().contains("exceeds maximum"));
}

#[test]
fn test_policy_override_adjusts_fee_payer_gas_limit() {
    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let expected = vec![Transfer {
        amount: U256::from(100u64),
        recipient,
        memo: None,
    }];
    let calls = vec![tempo_alloy::primitives::transaction::Call {
        to: TxKind::Call(currency),
        value: U256::ZERO,
        input: make_transfer_input(recipient, U256::from(100u64)),
    }];

    let build_method = || {
        let provider =
            alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
                .connect_http("http://127.0.0.1:1".parse().unwrap());
        ChargeMethod::new(provider).with_memory_store()
    };

    // Lower ceiling: default (2M) would accept 2.5M, override (500k) rejects.
    let lowered = build_method().with_fee_payer_policy_override(FeePayerPolicyOverride {
        max_gas: Some(500_000),
        ..Default::default()
    });
    let tx_under_default_over_override = encode_signed_tx(calls.clone(), 500_001);
    let error = lowered
        .validate_transaction_transfers(
            &tx_under_default_over_override,
            currency,
            &expected,
            CHAIN_ID,
            true,
        )
        .unwrap_err();
    assert!(error.to_string().contains("exceeds maximum 500000"));

    // Raise ceiling: default (2M) would reject 2.5M, override (3M) accepts.
    let raised = build_method().with_fee_payer_policy_override(FeePayerPolicyOverride {
        max_gas: Some(3_000_000),
        ..Default::default()
    });
    let tx_over_default_under_override = encode_signed_tx(calls, 2_500_000);
    raised
        .validate_transaction_transfers(
            &tx_over_default_under_override,
            currency,
            &expected,
            CHAIN_ID,
            true,
        )
        .expect("override should raise ceiling above default");
}

/// A sponsored transaction that installs its access key may by default also
/// declare the gas the node charges to install it, as in mppx, so the mainnet
/// Tempo ID installation fits, a small key keeps the previous 8,000,000, and a
/// `max_gas` override replaces that default either way.
#[test]
fn test_key_authorization_raises_default_fee_payer_gas_limit() {
    use alloy::eips::Encodable2718;
    use alloy::signers::SignerSync;
    use tempo_alloy::primitives::transaction::{
        KeyAuthorization, PrimitiveSignature, SignatureType, SignedKeyAuthorization,
    };

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let expected = vec![Transfer {
        amount: U256::from(100u64),
        recipient,
        memo: None,
    }];
    let root = alloy::signers::local::PrivateKeySigner::random();
    let key = alloy::signers::local::PrivateKeySigner::random();
    let sign = |authorization: KeyAuthorization| {
        let signature = root
            .sign_hash_sync(&authorization.signature_hash())
            .unwrap();
        authorization.into_signed(PrimitiveSignature::Secp256k1(signature))
    };
    let tempo_id = sign(super::super::super::tempo_id_key_authorization(
        key.address(),
    ));
    let unrestricted = sign(KeyAuthorization::unrestricted(
        CHAIN_ID,
        SignatureType::Secp256k1,
        key.address(),
    ));
    let encode = |gas_limit: u64, key_authorization: Option<&SignedKeyAuthorization>| {
        let tx = tempo_alloy::primitives::TempoTransaction {
            chain_id: CHAIN_ID,
            nonce: 0,
            nonce_key: U256::MAX,
            gas_limit,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            fee_token: Some(currency),
            fee_payer_signature: None,
            valid_before: None,
            valid_after: None,
            calls: vec![tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(currency),
                value: U256::ZERO,
                input: make_transfer_input(recipient, U256::from(100u64)),
            }],
            access_list: Default::default(),
            tempo_authorization_list: vec![],
            key_authorization: key_authorization.cloned(),
        };
        let signature: tempo_alloy::primitives::transaction::TempoSignature =
            root.sign_hash_sync(&tx.signature_hash()).unwrap().into();
        tx.into_signed(signature).encoded_2718()
    };
    let method = |max_gas: Option<u64>| {
        let provider =
            alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
                .connect_http("http://127.0.0.1:1".parse().unwrap());
        ChargeMethod::new(provider)
            .with_memory_store()
            .with_fee_payer_policy_override(FeePayerPolicyOverride {
                max_gas,
                ..Default::default()
            })
    };
    let validate = |max_gas: Option<u64>,
                    gas_limit: u64,
                    key_authorization: Option<&SignedKeyAuthorization>| {
        method(max_gas).validate_transaction_transfers(
            &encode(gas_limit, key_authorization),
            currency,
            &expected,
            CHAIN_ID,
            true,
        )
    };

    // The gas the client signs for it: the node's 9,735,096 estimate, a
    // 5,000 buffer and the fee payer's 2,600 account access.
    validate(None, 9_742_696, Some(&tempo_id)).unwrap();
    validate(None, 11_598_100, Some(&tempo_id)).unwrap();
    let error = validate(None, 11_598_101, Some(&tempo_id)).unwrap_err();
    assert!(
        error.to_string().contains("exceeds maximum 11598100"),
        "{error}"
    );
    // A client that signs a fixed 4.9M for a small key is still sponsored.
    validate(None, 4_922_387, Some(&unrestricted)).unwrap();
    validate(None, 8_000_000, Some(&unrestricted)).unwrap();
    let error = validate(None, 8_000_001, Some(&unrestricted)).unwrap_err();
    assert!(
        error.to_string().contains("exceeds maximum 8000000"),
        "{error}"
    );
    let error = validate(None, MAX_FEE_PAYER_GAS_LIMIT + 1, None).unwrap_err();
    assert!(
        error.to_string().contains("exceeds maximum 2000000"),
        "{error}"
    );
    let error = validate(Some(3_000_000), 3_000_001, Some(&unrestricted)).unwrap_err();
    assert!(
        error.to_string().contains("exceeds maximum 3000000"),
        "{error}"
    );
    validate(Some(12_000_000), 12_000_000, Some(&tempo_id)).unwrap();
}

/// A split can carry attribution, but cannot replace the requested primary memo.
#[test]
fn test_server_memo_unsponsored_pull_needs_challenge_attribution() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();
    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let split = Address::repeat_byte(0x34);
    let bound = attribution::encode("challenge-123", "api.example.com", None);
    let other = attribution::encode("challenge-456", "api.example.com", None);
    let request = ChargeRequest {
        amount: "100".into(),
        currency: format!("{currency:#x}"),
        recipient: Some(format!("{recipient:#x}")),
        method_details: Some(serde_json::json!({
            "chainId": CHAIN_ID,
            "memo": alloy::hex::encode_prefixed([0xab; 32]),
            "splits": [{ "amount": "40", "recipient": format!("{split:#x}") }]
        })),
        ..Default::default()
    };
    for (primary, split_memo, should_accept) in [
        (Some([0xab; 32]), None, false),
        (Some([0xab; 32]), Some(bound), true),
        (Some(bound), None, false),
        (None, Some(bound), false),
        (Some([0xab; 32]), Some(other), false),
        (Some(bound), Some(other), false),
    ] {
        let input = |to, amount: u64, memo: Option<[u8; 32]>| match memo {
            Some(memo) => make_transfer_with_memo_input(to, U256::from(amount), memo),
            None => make_transfer_input(to, U256::from(amount)),
        };
        let tx_bytes = encode_signed_tx(
            vec![
                tempo_alloy::primitives::transaction::Call {
                    to: TxKind::Call(currency),
                    value: U256::ZERO,
                    input: input(recipient, 60, primary),
                },
                tempo_alloy::primitives::transaction::Call {
                    to: TxKind::Call(currency),
                    value: U256::ZERO,
                    input: input(split, 40, split_memo),
                },
            ],
            MAX_FEE_PAYER_GAS_LIMIT,
        );
        let result = method.validate_transaction_credential(
            &alloy::hex::encode_prefixed(&tx_bytes),
            &request,
            CHAIN_ID,
            "challenge-123",
            "api.example.com",
            None,
        );
        assert_eq!(
            result.is_ok(),
            should_accept,
            "primary {primary:?}, split {split_memo:?}: {result:?}"
        );
    }
}

/// A sponsored pull without a requested memo, for a Challenge
/// without a body digest, needs no attribution memo, as in the mppx server;
/// its matched transfers still carry no other Challenge's attribution.
#[test]
fn test_sponsored_pull_without_requested_memo_rejects_other_attribution() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();
    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let bound = attribution::encode("challenge-123", "api.example.com", None);
    let other = attribution::encode("challenge-456", "api.example.com", None);
    let expected = [Transfer {
        amount: U256::from(100),
        recipient,
        memo: None,
    }];
    for (memo, should_accept) in [
        (Some([0xab; 32]), true),
        (None, true),
        (Some(bound), true),
        (Some(other), false),
    ] {
        let input = match memo {
            Some(memo) => make_transfer_with_memo_input(recipient, U256::from(100), memo),
            None => make_transfer_input(recipient, U256::from(100)),
        };
        let tx_bytes = encode_signed_tx(
            vec![tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(currency),
                value: U256::ZERO,
                input,
            }],
            MAX_FEE_PAYER_GAS_LIMIT,
        );
        for bound_memo_optional in [true, false] {
            let result = method.validate_transaction_transfers_with_machine_token(
                &tx_bytes,
                currency,
                &expected,
                CHAIN_ID,
                TransactionValidationOptions {
                    require_exact_calls: true,
                    challenge_binding: Some(("challenge-123", "api.example.com")),
                    bound_memo_optional,
                    ..Default::default()
                },
            );
            // Without the exception, only this Challenge's attribution pays.
            let expected = if bound_memo_optional {
                should_accept
            } else {
                memo == Some(bound)
            };
            assert_eq!(result.is_ok(), expected, "memo {memo:?}: {result:?}");
        }
    }
}

/// The attribution memo is optional only for a sponsored request with a
/// Challenge without a body digest.
#[test]
fn test_bound_memo_optional_needs_fee_payer_and_no_digest() {
    let memo = alloy::hex::encode_prefixed([0xab; 32]);
    let request = |details: serde_json::Value| ChargeRequest {
        amount: "100".into(),
        currency: format!("{:#x}", Address::repeat_byte(0x20)),
        recipient: Some(format!("{:#x}", Address::repeat_byte(0x33))),
        method_details: Some(details),
        ..Default::default()
    };
    let optional = |details, digest| {
        super::super::transaction_credential::bound_memo_optional(&request(details), digest)
    };
    assert!(optional(
        serde_json::json!({ "feePayer": true, "memo": memo }),
        None
    ));
    assert!(!optional(
        serde_json::json!({ "feePayer": true, "memo": memo }),
        Some("sha-256=:abc=:")
    ));
    assert!(!optional(serde_json::json!({ "memo": memo }), None));
    assert!(optional(serde_json::json!({ "feePayer": true }), None));
    assert!(!optional(
        serde_json::json!({ "feePayer": true }),
        Some("sha-256=:abc=:")
    ));
}

/// The stock client's transaction for a server-memo Challenge, which carries
/// the server memo in place of the attribution memo, is accepted exactly
/// where the verifier (as the mppx server) needs no attribution memo: a
/// sponsored charge for a Challenge without a body digest. That is the only
/// server-memo charge issuance allows.
#[cfg(feature = "client")]
#[test]
fn test_stock_client_server_memo_transaction_meets_the_verifier() {
    use crate::client::tempo::charge::TempoCharge;
    use crate::protocol::core::{Base64UrlJson, PaymentChallenge};

    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();
    let currency: Address = "0x20c0000000000000000000000000000000000020"
        .parse()
        .unwrap();
    let recipient = Address::repeat_byte(0x33);
    let server_memo = alloy::hex::encode_prefixed([0xab; 32]);
    for (sponsored, digest, should_accept) in [
        (true, None, true),
        (true, Some("sha-256=:abc=:"), false),
        (false, None, false),
    ] {
        let request = ChargeRequest {
            amount: "100".into(),
            currency: format!("{currency:#x}"),
            recipient: Some(format!("{recipient:#x}")),
            method_details: Some(serde_json::json!({
                "chainId": CHAIN_ID,
                "feePayer": sponsored,
                "memo": server_memo,
            })),
            ..Default::default()
        };
        let challenge = PaymentChallenge::new(
            "challenge-123",
            "api.example.com",
            "tempo",
            "charge",
            Base64UrlJson::from_typed(&request).unwrap(),
        );
        let memo = TempoCharge::from_challenge(&challenge)
            .unwrap()
            .memo()
            .unwrap();
        assert_eq!(memo, [0xab; 32]);
        let tx_bytes = encode_signed_tx(
            vec![tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(currency),
                value: U256::ZERO,
                input: make_transfer_with_memo_input(recipient, U256::from(100), memo),
            }],
            MAX_FEE_PAYER_GAS_LIMIT,
        );
        let result = method.validate_transaction_transfers_with_machine_token(
            &tx_bytes,
            currency,
            &get_request_transfers(&request).unwrap(),
            CHAIN_ID,
            TransactionValidationOptions {
                require_exact_calls: sponsored,
                challenge_binding: Some(("challenge-123", "api.example.com")),
                bound_memo_optional: super::super::transaction_credential::bound_memo_optional(
                    &request, digest,
                ),
                ..Default::default()
            },
        );
        assert_eq!(
            result.is_ok(),
            should_accept,
            "sponsored {sponsored}, digest {digest:?}: {result:?}"
        );
        // Issuance refuses every server-memo charge the stock client can't pay.
        assert_eq!(
            crate::protocol::methods::tempo::refuse_unpayable_server_memo(&request, digest).is_ok(),
            should_accept,
            "sponsored {sponsored}, digest {digest:?}"
        );
    }
}

/// Attribution cannot substitute for the memo the request sets.
#[test]
fn test_older_client_attribution_memo_does_not_replace_server_memo() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();
    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let older_client_memo = attribution::encode("challenge-123", "api.example.com", Some("my-app"));
    for (sponsored, digest) in [
        (true, None),
        (true, Some("sha-256=:abc=:")),
        (false, None),
        (false, Some("sha-256=:abc=:")),
    ] {
        let request = ChargeRequest {
            amount: "100".into(),
            currency: format!("{currency:#x}"),
            recipient: Some(format!("{recipient:#x}")),
            method_details: Some(serde_json::json!({
                "chainId": CHAIN_ID,
                "feePayer": sponsored,
                "memo": alloy::hex::encode_prefixed([0xab; 32]),
            })),
            ..Default::default()
        };
        let tx_bytes = encode_signed_tx(
            vec![tempo_alloy::primitives::transaction::Call {
                to: TxKind::Call(currency),
                value: U256::ZERO,
                input: make_transfer_with_memo_input(recipient, U256::from(100), older_client_memo),
            }],
            MAX_FEE_PAYER_GAS_LIMIT,
        );
        let result = method.validate_transaction_transfers_with_machine_token(
            &tx_bytes,
            currency,
            &get_request_transfers(&request).unwrap(),
            CHAIN_ID,
            TransactionValidationOptions {
                require_exact_calls: sponsored,
                challenge_binding: Some(("challenge-123", "api.example.com")),
                bound_memo_optional: super::super::transaction_credential::bound_memo_optional(
                    &request, digest,
                ),
                ..Default::default()
            },
        );
        assert!(
            result.is_err(),
            "sponsored {sponsored}, digest {digest:?}: {result:?}"
        );
        if !sponsored {
            let result = method.validate_transaction_credential(
                &alloy::hex::encode_prefixed(&tx_bytes),
                &request,
                CHAIN_ID,
                "challenge-123",
                "api.example.com",
                digest,
            );
            assert!(result.is_err(), "digest {digest:?}: {result:?}");
        }
    }
}

/// A `transferWithMemo` call padded past its 100 bytes makes no transfer
/// the verifier matches, so it neither pays a charge nor slips another
/// Challenge's attribution memo past a sponsored server-memo pull: the
/// sponsored transaction must hold exactly one call per expected transfer.
#[test]
fn test_padded_transfer_with_memo_call_is_never_matched() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();
    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let bound = attribution::encode("challenge-123", "api.example.com", None);
    let other = attribution::encode("challenge-456", "api.example.com", None);
    let call = |input: Bytes| tempo_alloy::primitives::transaction::Call {
        to: TxKind::Call(currency),
        value: U256::ZERO,
        input,
    };
    let padded = |memo: [u8; 32]| {
        let mut input = make_transfer_with_memo_input(recipient, U256::from(100), memo).to_vec();
        input.extend_from_slice(&[0u8; 32]);
        Bytes::from(input)
    };
    let plain = make_transfer_input(recipient, U256::from(100));
    let expected = [Transfer {
        amount: U256::from(100),
        recipient,
        memo: None,
    }];
    for (name, calls, require_exact_calls, bound_memo_optional) in [
        // Sponsored server-memo pull, no attribution memo required.
        (
            "sponsored, padded other alone",
            vec![call(padded(other))],
            true,
            true,
        ),
        (
            "sponsored, plain primary and padded other",
            vec![call(plain.clone()), call(padded(other))],
            true,
            true,
        ),
        // A padded call carrying this Challenge's attribution memo can't
        // stand in for the attribution an unsponsored pull needs.
        (
            "unsponsored, padded bound alone",
            vec![call(padded(bound))],
            false,
            false,
        ),
        (
            "unsponsored, plain primary and padded bound",
            vec![call(plain.clone()), call(padded(bound))],
            false,
            false,
        ),
    ] {
        let tx_bytes = encode_signed_tx(calls, MAX_FEE_PAYER_GAS_LIMIT);
        let result = method.validate_transaction_transfers_with_machine_token(
            &tx_bytes,
            currency,
            &expected,
            CHAIN_ID,
            TransactionValidationOptions {
                require_exact_calls,
                challenge_binding: Some(("challenge-123", "api.example.com")),
                bound_memo_optional,
                ..Default::default()
            },
        );
        assert!(result.is_err(), "{name}: {result:?}");
    }
}
