# -*- coding: utf-8 -*-
#: Object types for object ids (merged S1 + PQB + KA-1)
object_type = {}
object_type["null"] = 0
object_type["base"] = 1
object_type["account"] = 2
object_type["asset"] = 3
object_type["force_settlement"] = 4
object_type["committee_member"] = 5
object_type["witness"] = 6
object_type["limit_order"] = 7
object_type["call_order"] = 8
object_type["custom"] = 9
object_type["proposal"] = 10
object_type["operation_history"] = 11
object_type["withdraw_permission"] = 12
object_type["vesting_balance"] = 13
object_type["worker"] = 14
object_type["balance"] = 15
object_type["htlc"] = 16
object_type["custom_authority"] = 17
object_type["ticket"] = 18
object_type["liquidity_pool"] = 19
object_type["state_anchor"] = 20
object_type["credit_offer"] = 21
object_type["credit_deal"] = 22
object_type["key_balance"] = 23
# Oracle object type (space 1, kept for reference_asset_id_type used by
# reference_mapping in oracle.hpp / asset_ops.hpp price_oracle_binding)
object_type["oracle"] = 24
object_type["reference_asset"] = 25
# Space 2 implementation objects
object_type["registry"] = 19  # 2.19
object_type["anchor"] = 20    # 2.20
object_type["stealth_nullifier"] = 21  # 2.21
object_type["stealth_status"] = 22     # 2.22
object_type["OBJECT_TYPE_COUNT"] = 25
