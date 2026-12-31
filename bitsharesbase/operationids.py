# -*- coding: utf-8 -*-
#: Operation ids - MUST match core graphene::protocol::operation static_variant order exactly (tags 0-125)
#: Core uses _operation suffix for all operations; Python mirrors this for consistency.
ops = [
    # 0-5: Basic transfers and orders
    "transfer_operation",
    "limit_order_create_operation",
    "limit_order_cancel_operation",
    "call_order_update_operation",
    "fill_order_operation",           # VIRTUAL
    "account_create_operation",
    # 6-9: Account operations
    "account_update_operation",
    "account_whitelist_operation",
    "account_upgrade_operation",
    "account_transfer_operation",
    # 10-19: Asset operations
    "asset_create_operation",
    "asset_update_operation",
    "asset_update_bitasset_operation",
    "asset_update_feed_producers_operation",
    "asset_issue_operation",
    "asset_reserve_operation",
    "asset_fund_fee_pool_operation",
    "asset_settle_operation",
    "asset_global_settle_operation",
    "asset_publish_feed_operation",
    # 20-21: Witness operations
    "witness_create_operation",
    "witness_update_operation",
    # 22-24: Proposal operations
    "proposal_create_operation",
    "proposal_update_operation",
    "proposal_delete_operation",
    # 25-28: Withdraw permission operations
    "withdraw_permission_create_operation",
    "withdraw_permission_update_operation",
    "withdraw_permission_claim_operation",
    "withdraw_permission_delete_operation",
    # 29-31: Committee member operations
    "committee_member_create_operation",
    "committee_member_update_operation",
    "committee_member_update_global_parameters_operation",
    # 32-33: Vesting balance operations
    "vesting_balance_create_operation",
    "vesting_balance_withdraw_operation",
    # 34: Worker
    "worker_create_operation",
    # 35: Custom
    "custom_operation",
    # 36: Assert
    "assert_operation",
    # 37: Balance claim
    "balance_claim_operation",
    # 38: Override transfer
    "override_transfer_operation",
    # 39-41: Confidential operations (blind)
    "transfer_to_blind_operation",
    "blind_transfer_operation",
    "transfer_from_blind_operation",
    # 42: Asset settle cancel (VIRTUAL)
    "asset_settle_cancel_operation",
    # 43: Asset claim fees
    "asset_claim_fees_operation",
    # 44: FBA distribute (VIRTUAL)
    "fba_distribute_operation",
    # 45-46: Bid collateral
    "bid_collateral_operation",
    "execute_bid_operation",          # VIRTUAL
    # 47: Asset claim pool
    "asset_claim_pool_operation",
    # 48: Asset update issuer
    "asset_update_issuer_operation",
    # 49-53: HTLC operations
    "htlc_create_operation",
    "htlc_redeem_operation",
    "htlc_redeemed_operation",        # VIRTUAL
    "htlc_extend_operation",
    "htlc_refund_operation",          # VIRTUAL
    # 54-56: Custom authority operations
    "custom_authority_create_operation",
    "custom_authority_update_operation",
    "custom_authority_delete_operation",
    # 57-58: Ticket operations
    "ticket_create_operation",
    "ticket_update_operation",
    # 59-63: Liquidity pool operations
    "liquidity_pool_create_operation",
    "liquidity_pool_delete_operation",
    "liquidity_pool_deposit_operation",
    "liquidity_pool_withdraw_operation",
    "liquidity_pool_exchange_operation",
    # 64-68: Samet fund operations
    "samet_fund_create_operation",
    "samet_fund_delete_operation",
    "samet_fund_update_operation",
    "samet_fund_borrow_operation",
    "samet_fund_repay_operation",
    # 69-72: Credit offer operations
    "credit_offer_create_operation",
    "credit_offer_delete_operation",
    "credit_offer_update_operation",
    "credit_offer_accept_operation",
    # 73-75: Credit deal and liquidity pool update
    "credit_deal_repay_operation",
    "credit_deal_expired_operation",  # VIRTUAL
    "liquidity_pool_update_operation",
    # 76-77: Credit deal update and limit order update
    "credit_deal_update_operation",
    "limit_order_update_operation",
    # 78-79: PQ migration operations
    "unblind_to_pq_account_operation",
    "account_migrate_pq_operation",
    # 80: Recovery commitment
    "recovery_commitment_operation",
    # 81-83: Key-addressed transfers (BTS-KA-1 / Fork 3)
    "key_transfer_operation",
    "key_claim_operation",
    "key_account_create_operation",
    # 84-85: Prunable Witness Nodes (PWND) anchor operations
    "attest_anchor_operation",
    "dispute_anchor_operation",
    # 86-111: Track-B operations (fail-closed)
    "oracle_create_operation",
    "oracle_update_operation",
    "oracle_delete_operation",
    "oracle_publish_operation",
    "reference_asset_create_operation",
    "vault_register_operation",
    "vault_bond_lock_operation",
    "oracle_bond_lock_operation",
    "oracle_bond_release_operation",
    "vault_challenge_operation",
    "oracle_dispute_operation",
    "oracle_dispute_escalate_operation",
    "challenge_vote_operation",
    "vault_rotate_operation",
    "vault_bond_release_operation",
    "vault_resolve_operation",
    "pair_freeze_operation",
    "winddown_claim_operation",
    "oracle_fallback_set_operation",
    "oracle_unfreeze_operation",
    "seasoning_verify_operation",
    "hybrid_mint_operation",
    "hybrid_redeem_operation",
    "offset_deposit_operation",
    "offset_claim_operation",
    "issuance_exit_request_operation",
    # 112-116: Stealth operations (active after committee activation)
    "stealth_transfer_operation",
    "freeze_blind_operation",
    "turnstile_reproof_operation",
    "parity_review_operation",
    "stealth_explicit_spend_operation",
    # 117: Stealth swap (RESERVED, fail-closed, no evaluator)
    "stealth_pool_exchange_operation",
    # 118-125: Track-B operations continued (fail-closed)
    "oracle_foreign_publish_operation",
    "accs_declare_gateway_operation",
    "accs_deactivate_gateway_operation",
    "accs_create_offer_operation",
    "accs_cancel_offer_operation",
    "accs_match_offer_operation",
    "accs_fulfill_operation",
    "accs_claim_griefing_operation",
]
operations = {o: ops.index(o) for o in ops}


def getOperationNameForId(i):
    """Convert an operation id into the corresponding string."""
    for key in operations:
        if int(operations[key]) is int(i):
            return key
    return "Unknown Operation ID %d" % i


def getOperationName(id: str):
    """This method returns the name representation of an operation given its value as
    used in the API."""
    if isinstance(id, str):
        # Some graphene chains (e.g. steem) do not encode the
        # operation_type as id but in its string form
        assert id in operations.keys(), "Unknown operation {}".format(id)
        return id
    elif isinstance(id, int):
        return getOperationNameForId(id)
    else:
        raise ValueError
