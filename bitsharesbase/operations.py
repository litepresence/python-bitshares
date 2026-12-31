# -*- coding: utf-8 -*-
from collections import OrderedDict

from graphenebase.types import (
    Array,
    Bool,
    Bytes,
    Fixed_array,
    Id,
    Int16,
    Int64,
    Map,
    Optional,
    PointInTime,
    Set,
    Static_variant,
    String,
    Uint8,
    Uint16,
    Uint32,
    Uint64,
    Varint32,
    Void,
    Ripemd160,
    Sha1,
    Sha256,
    Hash160,
)
from graphenebase.types import Hash as GrapheneHash

# Object type registrations are in bitsharesbase.objecttypes
from .objects import ObjectId

from .account import PublicKey
from .objects import (
    AccountCreateExtensions,
    AccountOptions,
    Asset,
    AssetOptions,
    BitAssetOptions,
    BlindFactor,
    Blind_input,
    CallOrderExtension,
    GrapheneObject,
    Memo,
    ObjectId,
    Operation,
    Permission,
    PublicKeyWeightPair,
    PQPublicKeyWeightPair,
    Sha384,
    Price,
    PriceFeed,
    Worker_initializer,
    isArgsThisClass,
    AssertPredicate,
)
from .operationids import operations


def _sig_bytes(sig):
    """Serialize a 65-byte compact signature with no length prefix.

    Core C++ signature_type (compact_signature) serializes exactly 65 bytes.
    JS serializer uses bytes(65) which also produces exactly 65 bytes.
    Python's Bytes type prepends a varint length prefix, so we avoid it here
    and return raw bytes instead.
    """
    if isinstance(sig, str):
        sig = bytes.fromhex(sig)
    return sig


default_prefix = "BTS"
class_idmap = {}
class_namemap = {}


def fill_classmaps():
    for name, ind in operations.items():
        # Strip "_operation" suffix to get base class name
        base_name = name[:-len("_operation")] if name.endswith("_operation") else name
        # Try both with and without "_operation" suffix, since some classes
        # include it in their name (e.g., Account_migrate_pq_operation) and
        # some don't (e.g., Transfer, Account_create)
        candidates = [
            base_name[0:1].upper() + base_name[1:],  # without _operation
            (base_name[0:1].upper() + base_name[1:]) + "_operation",  # with _operation
        ]
        for classname in candidates:
            if classname in globals():
                class_namemap[classname] = ind
                class_idmap[ind] = globals()[classname]
                break


def getOperationClassForId(op_id):
    """Convert an operation id into the corresponding class."""
    return class_idmap[op_id] if op_id in class_idmap else None


def getOperationIdForClass(name):
    """Convert an operation classname into the corresponding id."""
    return class_namemap[name] if name in class_namemap else None


def getOperationNameForId(i):
    """Convert an operation id into the corresponding string."""
    for key in operations:
        if int(operations[key]) is int(i):
            return key
    return "Unknown Operation ID %d" % i


class Transfer(GrapheneObject):
    def __init__(self, *args, **kwargs):
        # Allow for overwrite of prefix
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            prefix = kwargs.get("prefix", default_prefix)
            if "memo" in kwargs and kwargs["memo"]:
                if isinstance(kwargs["memo"], dict):
                    kwargs["memo"]["prefix"] = prefix
                    memo = Optional(Memo(**kwargs["memo"]))
                else:
                    memo = Optional(Memo(kwargs["memo"]))
            else:
                memo = Optional(None)
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("from", ObjectId(kwargs["from"], "account")),
                        ("to", ObjectId(kwargs["to"], "account")),
                        ("amount", Asset(kwargs["amount"])),
                        ("memo", memo),
                        ("extensions", Set([])),
                    ]
                )
            )


class Asset_publish_feed(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("publisher", ObjectId(kwargs["publisher"], "account")),
                        ("asset_id", ObjectId(kwargs["asset_id"], "asset")),
                        ("feed", PriceFeed(kwargs["feed"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Asset_create(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            if kwargs.get("bitasset_opts"):
                bitasset_opts = Optional(BitAssetOptions(kwargs["bitasset_opts"]))
            else:
                bitasset_opts = Optional(None)
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("issuer", ObjectId(kwargs["issuer"], "account")),
                        ("symbol", String(kwargs["symbol"])),
                        ("precision", Uint8(kwargs["precision"])),
                        ("common_options", AssetOptions(kwargs["common_options"])),
                        ("bitasset_opts", bitasset_opts),
                        (
                            "is_prediction_market",
                            Bool(bool(kwargs["is_prediction_market"])),
                        ),
                        ("extensions", Set([])),
                    ]
                )
            )


class Asset_update(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            if "new_issuer" in kwargs:
                raise ValueError(
                    "Cannot change asset_issuer with Asset_update anylonger! (BSIP29)"
                )
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("issuer", ObjectId(kwargs["issuer"], "account")),
                        (
                            "asset_to_update",
                            ObjectId(kwargs["asset_to_update"], "asset"),
                        ),
                        ("new_issuer", Optional(None)),
                        ("new_options", AssetOptions(kwargs["new_options"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Asset_update_bitasset(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("issuer", ObjectId(kwargs["issuer"], "account")),
                        (
                            "asset_to_update",
                            ObjectId(kwargs["asset_to_update"], "asset"),
                        ),
                        ("new_options", BitAssetOptions(kwargs["new_options"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Asset_issue(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            prefix = kwargs.get("prefix", default_prefix)

            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            if "memo" in kwargs and kwargs["memo"]:
                memo = Optional(Memo(prefix=prefix, **kwargs["memo"]))
            else:
                memo = Optional(None)
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("issuer", ObjectId(kwargs["issuer"], "account")),
                        ("asset_to_issue", Asset(kwargs["asset_to_issue"])),
                        (
                            "issue_to_account",
                            ObjectId(kwargs["issue_to_account"], "account"),
                        ),
                        ("memo", memo),
                        ("extensions", Set([])),
                    ]
                )
            )


class Op_wrapper(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(OrderedDict([("op", Operation(kwargs["op"]))]))


class Proposal_create(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            if "review_period_seconds" in kwargs:
                review = Optional(Uint32(kwargs["review_period_seconds"]))
            else:
                review = Optional(None)
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        (
                            "fee_paying_account",
                            ObjectId(kwargs["fee_paying_account"], "account"),
                        ),
                        ("expiration_time", PointInTime(kwargs["expiration_time"])),
                        (
                            "proposed_ops",
                            Array([Op_wrapper(o) for o in kwargs["proposed_ops"]]),
                        ),
                        ("review_period_seconds", review),
                        ("extensions", Set([])),
                    ]
                )
            )


class Proposal_update(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            for o in [
                "active_approvals_to_add",
                "active_approvals_to_remove",
                "owner_approvals_to_add",
                "owner_approvals_to_remove",
                "key_approvals_to_add",
                "key_approvals_to_remove",
            ]:
                if o not in kwargs:
                    kwargs[o] = []

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        (
                            "fee_paying_account",
                            ObjectId(kwargs["fee_paying_account"], "account"),
                        ),
                        ("proposal", ObjectId(kwargs["proposal"], "proposal")),
                        (
                            "active_approvals_to_add",
                            Array(
                                [
                                    ObjectId(o, "account")
                                    for o in kwargs["active_approvals_to_add"]
                                ]
                            ),
                        ),
                        (
                            "active_approvals_to_remove",
                            Array(
                                [
                                    ObjectId(o, "account")
                                    for o in kwargs["active_approvals_to_remove"]
                                ]
                            ),
                        ),
                        (
                            "owner_approvals_to_add",
                            Array(
                                [
                                    ObjectId(o, "account")
                                    for o in kwargs["owner_approvals_to_add"]
                                ]
                            ),
                        ),
                        (
                            "owner_approvals_to_remove",
                            Array(
                                [
                                    ObjectId(o, "account")
                                    for o in kwargs["owner_approvals_to_remove"]
                                ]
                            ),
                        ),
                        (
                            "key_approvals_to_add",
                            Array(
                                [PublicKey(o) for o in kwargs["key_approvals_to_add"]]
                            ),
                        ),
                        (
                            "key_approvals_to_remove",
                            Array(
                                [
                                    PublicKey(o)
                                    for o in kwargs["key_approvals_to_remove"]
                                ]
                            ),
                        ),
                        ("extensions", Set([])),
                    ]
                )
            )


class Limit_order_create(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("seller", ObjectId(kwargs["seller"], "account")),
                        ("amount_to_sell", Asset(kwargs["amount_to_sell"])),
                        ("min_to_receive", Asset(kwargs["min_to_receive"])),
                        ("expiration", PointInTime(kwargs["expiration"])),
                        ("fill_or_kill", Bool(kwargs["fill_or_kill"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Limit_order_cancel(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        (
                            "fee_paying_account",
                            ObjectId(kwargs["fee_paying_account"], "account"),
                        ),
                        ("order", ObjectId(kwargs["order"], "limit_order")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Call_order_update(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        (
                            "funding_account",
                            ObjectId(kwargs["funding_account"], "account"),
                        ),
                        ("delta_collateral", Asset(kwargs["delta_collateral"])),
                        ("delta_debt", Asset(kwargs["delta_debt"])),
                        ("extensions", CallOrderExtension(kwargs["extensions"])),
                    ]
                )
            )


class Asset_fund_fee_pool(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("from_account", ObjectId(kwargs["from_account"], "account")),
                        ("asset_id", ObjectId(kwargs["asset_id"], "asset")),
                        ("amount", Int64(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Asset_claim_fees(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("issuer", ObjectId(kwargs["issuer"], "account")),
                        ("amount_to_claim", Asset(kwargs["amount_to_claim"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Asset_claim_pool(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("issuer", ObjectId(kwargs["issuer"], "account")),
                        ("asset_id", ObjectId(kwargs["asset_id"], "asset")),
                        ("amount_to_claim", Asset(kwargs["amount_to_claim"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Override_transfer(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            if "memo" in kwargs:
                memo = Optional(Memo(kwargs["memo"]))
            else:
                memo = Optional(None)
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("issuer", ObjectId(kwargs["issuer"], "account")),
                        ("from", ObjectId(kwargs["from"], "account")),
                        ("to", ObjectId(kwargs["to"], "account")),
                        ("amount", Asset(kwargs["amount"])),
                        ("memo", memo),
                        ("extensions", Set([])),
                    ]
                )
            )


class Account_create(GrapheneObject):
    def __init__(self, *args, **kwargs):
        # Allow for overwrite of prefix
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            prefix = kwargs.get("prefix", default_prefix)

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("registrar", ObjectId(kwargs["registrar"], "account")),
                        ("referrer", ObjectId(kwargs["referrer"], "account")),
                        ("referrer_percent", Uint16(kwargs["referrer_percent"])),
                        ("name", String(kwargs["name"])),
                        ("owner", Permission(kwargs["owner"], prefix=prefix)),
                        ("active", Permission(kwargs["active"], prefix=prefix)),
                        ("options", AccountOptions(kwargs["options"], prefix=prefix)),
                        ("extensions", AccountCreateExtensions(kwargs["extensions"])),
                    ]
                )
            )


class Account_update(GrapheneObject):
    def __init__(self, *args, **kwargs):
        # Allow for overwrite of prefix
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            prefix = kwargs.get("prefix", default_prefix)

            if "owner" in kwargs:
                owner = Optional(Permission(kwargs["owner"], prefix=prefix))
            else:
                owner = Optional(None)

            if "active" in kwargs:
                active = Optional(Permission(kwargs["active"], prefix=prefix))
            else:
                active = Optional(None)

            if "new_options" in kwargs:
                options = Optional(AccountOptions(kwargs["new_options"], prefix=prefix))
            else:
                options = Optional(None)

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("owner", owner),
                        ("active", active),
                        ("new_options", options),
                        ("extensions", Set([])),
                    ]
                )
            )


class Account_whitelist(GrapheneObject):
    no_listing = 0  # < No opinion is specified about this account
    white_listed = 1  # < This account is whitelisted, but not blacklisted
    black_listed = 2  # < This account is blacklisted, but not whitelisted
    white_and_black_listed = 3  # < This account is both whitelisted and blacklisted

    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        (
                            "authorizing_account",
                            ObjectId(kwargs["authorizing_account"], "account"),
                        ),
                        (
                            "account_to_list",
                            ObjectId(kwargs["account_to_list"], "account"),
                        ),
                        ("new_listing", Uint8(kwargs["new_listing"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Vesting_balance_withdraw(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        (
                            "vesting_balance",
                            ObjectId(kwargs["vesting_balance"], "vesting_balance"),
                        ),
                        ("owner", ObjectId(kwargs["owner"], "account")),
                        ("amount", Asset(kwargs["amount"])),
                    ]
                )
            )


class Account_upgrade(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        (
                            "account_to_upgrade",
                            ObjectId(kwargs["account_to_upgrade"], "account"),
                        ),
                        (
                            "upgrade_to_lifetime_member",
                            Bool(kwargs["upgrade_to_lifetime_member"]),
                        ),
                        ("extensions", Set([])),
                    ]
                )
            )


class Witness_update(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            if "new_url" in kwargs and kwargs["new_url"]:
                new_url = Optional(String(kwargs["new_url"]))
            else:
                new_url = Optional(None)

            if "new_signing_key" in kwargs and kwargs["new_signing_key"]:
                new_signing_key = Optional(PublicKey(kwargs["new_signing_key"]))
            else:
                new_signing_key = Optional(None)

            # BTS-PQ-1: PQ-gated witness signing key. In legacy format this
            # emits zero bytes; in current format it carries the PQ key.
            new_pq_signing_key = Optional(None)
            if "new_pq_signing_key" in kwargs and kwargs["new_pq_signing_key"]:
                from bitsharesbase.pq.variants import PublicKeyVariant
                from bitsharesbase.pq.pq_format import pq_format, PQ_FORMAT_CURRENT
                with pq_format(PQ_FORMAT_CURRENT):
                    new_pq_signing_key = Optional(
                        PublicKeyVariant(kwargs["new_pq_signing_key"])
                    )

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("witness", ObjectId(kwargs["witness"], "witness")),
                        (
                            "witness_account",
                            ObjectId(kwargs["witness_account"], "account"),
                        ),
                        ("new_url", new_url),
                        ("new_signing_key", new_signing_key),
                        ("new_pq_signing_key", new_pq_signing_key),
                    ]
                )
            )


class Asset_update_feed_producers(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            kwargs["new_feed_producers"] = sorted(
                kwargs["new_feed_producers"], key=lambda x: float(x.split(".")[2])
            )

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("issuer", ObjectId(kwargs["issuer"], "account")),
                        (
                            "asset_to_update",
                            ObjectId(kwargs["asset_to_update"], "asset"),
                        ),
                        (
                            "new_feed_producers",
                            Array(
                                [
                                    ObjectId(o, "account")
                                    for o in kwargs["new_feed_producers"]
                                ]
                            ),
                        ),
                        ("extensions", Set([])),
                    ]
                )
            )


class Asset_reserve(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("payer", ObjectId(kwargs["payer"], "account")),
                        ("amount_to_reserve", Asset(kwargs["amount_to_reserve"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Worker_create(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("owner", ObjectId(kwargs["owner"], "account")),
                        ("work_begin_date", PointInTime(kwargs["work_begin_date"])),
                        ("work_end_date", PointInTime(kwargs["work_end_date"])),
                        ("daily_pay", Uint64(kwargs["daily_pay"])),
                        ("name", String(kwargs["name"])),
                        ("url", String(kwargs["url"])),
                        ("initializer", Worker_initializer(kwargs["initializer"])),
                    ]
                )
            )


class Withdraw_permission_create(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        (
                            "withdraw_from_account",
                            ObjectId(kwargs["withdraw_from_account"], "account"),
                        ),
                        (
                            "authorized_account",
                            ObjectId(kwargs["authorized_account"], "account"),
                        ),
                        ("withdrawal_limit", Asset(kwargs["withdrawal_limit"])),
                        (
                            "withdrawal_period_sec",
                            Uint32(kwargs["withdrawal_period_sec"]),
                        ),
                        (
                            "periods_until_expiration",
                            Uint32(kwargs["periods_until_expiration"]),
                        ),
                        ("period_start_time", PointInTime(kwargs["period_start_time"])),
                    ]
                )
            )


class Asset_global_settle(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("issuer", ObjectId(kwargs["issuer"], "account")),
                        (
                            "asset_to_settle",
                            ObjectId(kwargs["asset_to_settle"], "asset"),
                        ),
                        ("settle_price", Price(kwargs["settle_price"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Committee_member_create(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        (
                            "committee_member_account",
                            ObjectId(kwargs["committee_member_account"], "account"),
                        ),
                        ("url", String(kwargs["url"])),
                    ]
                )
            )


class Custom(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("payer", ObjectId(kwargs["payer"], "account")),
                        (
                            "required_auths",
                            Array(
                                [
                                    ObjectId(o, "account")
                                    for o in kwargs["required_auths"]
                                ]
                            ),
                        ),
                        ("id", Uint16(kwargs["id"])),
                        ("data", Bytes(kwargs["data"])),
                    ]
                )
            )


class Bid_collateral(GrapheneObject):
    def detail(self, *args, **kwargs):
        # New pygraphene interface!
        return OrderedDict(
            [
                ("fee", Asset(kwargs["fee"])),
                ("bidder", ObjectId(kwargs["bidder"], "account")),
                ("additional_collateral", Asset(kwargs["additional_collateral"])),
                ("debt_covered", Asset(kwargs["debt_covered"])),
                ("extensions", Set([])),
            ]
        )


class Balance_claim(GrapheneObject):
    def detail(self, *args, **kwargs):
        # New pygraphene interface!
        prefix = kwargs.pop("prefix", default_prefix)
        return OrderedDict(
            [
                ("fee", Asset(kwargs["fee"])),
                (
                    "deposit_to_account",
                    ObjectId(kwargs["deposit_to_account"], "account"),
                ),
                ("balance_to_claim", ObjectId(kwargs["balance_to_claim"], "balance")),
                (
                    "balance_owner_key",
                    PublicKey(kwargs["balance_owner_key"], prefix=prefix),
                ),
                ("total_claimed", Asset(kwargs["total_claimed"])),
            ]
        )


class Asset_settle(GrapheneObject):
    def detail(self, *args, **kwargs):
        # New pygraphene interface!
        return OrderedDict(
            [
                ("fee", Asset(kwargs["fee"])),
                ("account", ObjectId(kwargs["account"], "account")),
                ("amount", Asset(kwargs["amount"])),
                ("extensions", Set([])),
            ]
        )


class HtlcHash(Static_variant):
    elements = [Ripemd160, Sha1, Sha256, Hash160, Sha384]
    # Weak hash algorithms rejected post-fork (BSIP-139 / WP-C3)
    WEAK_HASH_IDS = {0, 1, 3}  # ripemd160, sha1, hash160

    def __init__(self, o):
        from .pq.pq_format import get_pq_format, PQ_FORMAT_CURRENT
        id = o[0]
        if len(self.elements) <= id:
            raise Exception("Unknown HTLC Hashing method")
        # Reject weak hashes in PQ format
        if get_pq_format() == PQ_FORMAT_CURRENT and id in self.WEAK_HASH_IDS:
            raise ValueError(
                "HTLC hash algorithm %d (weak) not allowed in PQ format" % id
            )
        data = self.elements[id](o[1])
        super().__init__(data, id)


class Htlc_create(GrapheneObject):
    def detail(self, *args, **kwargs):
        return OrderedDict(
            [
                ("fee", Asset(kwargs["fee"])),
                ("from", ObjectId(kwargs["from"], "account")),
                ("to", ObjectId(kwargs["to"], "account")),
                ("amount", Asset(kwargs["amount"])),
                ("preimage_hash", HtlcHash(kwargs["preimage_hash"])),
                ("preimage_size", Uint16(kwargs["preimage_size"])),
                ("claim_period_seconds", Uint32(kwargs["claim_period_seconds"])),
                ("extensions", Set([])),
            ]
        )


class Htlc_redeem(GrapheneObject):
    def detail(self, *args, **kwargs):
        return OrderedDict(
            [
                ("fee", Asset(kwargs["fee"])),
                ("htlc_id", ObjectId(kwargs["htlc_id"], "htlc")),
                ("redeemer", ObjectId(kwargs["redeemer"], "account")),
                ("preimage", Bytes(kwargs["preimage"])),
                ("extensions", Set([])),
            ]
        )


class Htlc_extend(GrapheneObject):
    def detail(self, *args, **kwargs):
        return OrderedDict(
            [
                ("fee", Asset(kwargs["fee"])),
                ("htlc_id", ObjectId(kwargs["htlc_id"], "htlc")),
                ("update_issuer", ObjectId(kwargs["update_issuer"], "account")),
                ("seconds_to_add", Uint32(kwargs["seconds_to_add"])),
                ("extensions", Set([])),
            ]
        )


class Asset_update_issuer(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("issuer", ObjectId(kwargs["issuer"], "account")),
                        (
                            "asset_to_update",
                            ObjectId(kwargs["asset_to_update"], "asset"),
                        ),
                        ("new_issuer", ObjectId(kwargs["new_issuer"], "account")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Assert(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        (
                            "fee_paying_account",
                            ObjectId(kwargs["fee_paying_account"], "account"),
                        ),
                        (
                            "predicates",
                            Array([AssertPredicate(o) for o in kwargs["predicates"]]),
                        ),
                        (
                            "required_auths",
                            Array(
                                [
                                    ObjectId(o, "account")
                                    for o in kwargs["required_auths"]
                                ]
                            ),
                        ),
                        ("extensions", Set([])),
                    ]
                )
            )


ticket_type_strings = [
    "liquid",
    "lock_180_days",
    "lock_360_days",
    "lock_720_days",
    "lock_forever",
]


class Ticket_create_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            if isinstance(kwargs["target_type"], int):
                target_type = Varint32(kwargs["target_type"])
            else:
                target_type = Varint32(ticket_type_strings.index(kwargs["target_type"]))

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("target_type", target_type),
                        ("amount", Asset(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Ticket_update_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            if isinstance(kwargs["target_type"], int):
                target_type = Varint32(kwargs["target_type"])
            else:
                target_type = Varint32(ticket_type_strings.index(kwargs["target_type"]))

            if kwargs.get("amount_for_new_target"):
                amount_for_new_target = Optional(Asset(kwargs["amount_for_new_target"]))
            else:
                amount_for_new_target = Optional(None)

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("ticket", ObjectId(kwargs["ticket"], "ticket")),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("target_type", target_type),
                        ("amount_for_new_target", amount_for_new_target),
                        ("extensions", Set([])),
                    ]
                )
            )


class Liquidity_pool_create(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("asset_a", ObjectId(kwargs["asset_a"], "asset")),
                        ("asset_b", ObjectId(kwargs["asset_b"], "asset")),
                        ("share_asset", ObjectId(kwargs["share_asset"], "asset")),
                        ("taker_fee_percent", Uint16(kwargs["taker_fee_percent"])),
                        (
                            "withdrawal_fee_percent",
                            Uint16(kwargs["withdrawal_fee_percent"]),
                        ),
                        ("extensions", Set([])),
                    ]
                )
            )


class Liquidity_pool_delete(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("pool", ObjectId(kwargs["pool"], "liquidity_pool")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Liquidity_pool_deposit(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("pool", ObjectId(kwargs["pool"], "liquidity_pool")),
                        ("amount_a", Asset(kwargs["amount_a"])),
                        ("amount_b", Asset(kwargs["amount_b"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Liquidity_pool_withdraw(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("pool", ObjectId(kwargs["pool"], "liquidity_pool")),
                        ("share_amount", Asset(kwargs["share_amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Liquidity_pool_exchange(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("pool", ObjectId(kwargs["pool"], "liquidity_pool")),
                        ("amount_to_sell", Asset(kwargs["amount_to_sell"])),
                        ("min_to_receive", Asset(kwargs["min_to_receive"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Account_migrate_pq_operation(GrapheneObject):
    """account_migrate_pq_operation (BSIP-137 / WP-C2).

    Atomically replaces an account's owner and active authorities with
    post-quantum variant keys, proposal-compatible (submittable as a
    proposed_op). Weights and thresholds are unchanged by the migration;
    mixed classical/PQ authorities are valid during the transition.

    owner / active are optional authority objects (may contain PQ key
    variants). new_memo_key is an optional KemKeyVariant (BTSKEM prefix,
    tag 0x00 on wire). migrate_address_auths is a bool that, when true,
    migrates address authorities to key_auths derived from the replacement
    keys. address_keys is the single replacement key list for all
    authorities, matching core's account_migrate_pq_operation.
    """

    def __bytes__(self):
        # account_migrate_pq only exists after the PQ fork; its authorities
        # always serialize with PQ-gated fields present regardless of the
        # ambient context (core only accepts this op post-latch).
        from .pq.pq_format import PQ_FORMAT_CURRENT, pq_format

        with pq_format(PQ_FORMAT_CURRENT):
            return super().__bytes__()

    def __init__(self, *args, **kwargs):
        from .pq.pq_format import PQ_FORMAT_CURRENT, pq_format
        from .pq.variants import KemKeyVariant

        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            # account_migrate_pq only exists after the PQ fork, so its
            # authorities always serialize in PQ "current" format.
            with pq_format(PQ_FORMAT_CURRENT):
                super().__init__(
                    OrderedDict(
                        [
                            ("fee", Asset(kwargs["fee"])),
                            ("account", ObjectId(kwargs["account"], "account")),
                            (
                                "owner",
                                (
                                    Optional(Permission(kwargs["owner"]))
                                    if kwargs.get("owner")
                                    else Optional(None)
                                ),
                            ),
                            (
                                "active",
                                (
                                    Optional(Permission(kwargs["active"]))
                                    if kwargs.get("active")
                                    else Optional(None)
                                ),
                            ),
                            (
                                "new_memo_key",
                                (
                                    Optional(
                                        kwargs["new_memo_key"]
                                        if isinstance(kwargs["new_memo_key"], KemKeyVariant)
                                        else KemKeyVariant(kwargs["new_memo_key"])
                                    )
                                    if kwargs.get("new_memo_key")
                                    else Optional(None)
                                ),
                            ),
                            (
                                "migrate_address_auths",
                                Bool(kwargs.get("migrate_address_auths", False)),
                            ),
                            (
                                "address_keys",
                                Array(
                                    [
                                        (
                                            PublicKeyWeightPair(entry[0], entry[1])
                                            if isinstance(entry, (tuple, list))
                                            else PublicKeyWeightPair(entry, 1)
                                        )
                                        for entry in kwargs.get("address_keys", [])
                                    ]
                                ),
                            ),
                        ]
                    )
                )


class Unblind_to_pq_account_operation(GrapheneObject):
    """unblind_to_pq_account_operation (BSIP-141 / WP-C2).

    Converts a blinded balance to a regular account balance during the PQ
    migration exit window. Allows users to move quantum-vulnerable blinded
    funds to post-quantum authorities before the legacy sunset.

    Matches core's unblind_to_pq_account_operation: fee, amount, inputs,
    to, pq_memo_key (optional KemKeyVariant), blinding_factor. No
    extensions field.

    The operation only exists after the PQ fork, so it always serializes in
    PQ ``current`` format (AR9-030). Its ``blind_input.owner`` authorities
    therefore carry ``pq_key_auths`` even when the caller does not enter a
    ``pq_format`` context.
    """

    def __bytes__(self):
        from .pq.pq_format import PQ_FORMAT_CURRENT, pq_format

        with pq_format(PQ_FORMAT_CURRENT):
            return super().__bytes__()

    def __init__(self, *args, **kwargs):
        from .pq.variants import KemKeyVariant

        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            def _blind_inputs(entries):
                pairs = []
                for entry in entries:
                    if isinstance(entry, dict):
                        pairs.append(Blind_input(entry))
                    elif isinstance(entry, Blind_input):
                        pairs.append(entry)
                    else:
                        raise ValueError("Invalid blind_input entry")
                return Array(pairs)

            if "pq_memo_key" in kwargs and kwargs["pq_memo_key"]:
                raw_key = kwargs["pq_memo_key"]
                if isinstance(raw_key, KemKeyVariant):
                    pq_memo_key = Optional(raw_key)
                else:
                    pq_memo_key = Optional(KemKeyVariant(raw_key))
            else:
                pq_memo_key = Optional(None)

            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("amount", Asset(kwargs["amount"])),
                        ("inputs", _blind_inputs(kwargs["inputs"])),
                        ("to", ObjectId(kwargs["to"], "account")),
                        (
                            "pq_memo_key",
                            pq_memo_key,
                        ),
                        (
                            "blinding_factor",
                            BlindFactor(kwargs["blinding_factor"]),
                        ),
                    ]
                )
            )


# Samet fund operations (tags 64-68)
class Samet_fund_create_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("issuer", ObjectId(kwargs["issuer"], "account")),
                        ("asset_id", ObjectId(kwargs["asset_id"], "asset")),
                        ("amount", Asset(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Samet_fund_delete_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("issuer", ObjectId(kwargs["issuer"], "account")),
                        ("fund_id", ObjectId(kwargs["fund_id"], "samet_fund")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Samet_fund_update_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("issuer", ObjectId(kwargs["issuer"], "account")),
                        ("fund_id", ObjectId(kwargs["fund_id"], "samet_fund")),
                        ("new_options", AssetOptions(kwargs["new_options"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Samet_fund_borrow_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("borrower", ObjectId(kwargs["borrower"], "account")),
                        ("fund_id", ObjectId(kwargs["fund_id"], "samet_fund")),
                        ("amount", Asset(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Samet_fund_repay_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("borrower", ObjectId(kwargs["borrower"], "account")),
                        ("fund_id", ObjectId(kwargs["fund_id"], "samet_fund")),
                        ("amount", Asset(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


# Credit offer operations (tags 69-72)
class Credit_offer_create_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("creator", ObjectId(kwargs["creator"], "account")),
                        ("asset_id", ObjectId(kwargs["asset_id"], "asset")),
                        ("amount", Asset(kwargs["amount"])),
                        ("interest_rate", Uint16(kwargs["interest_rate"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Credit_offer_delete_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("creator", ObjectId(kwargs["creator"], "account")),
                        ("offer_id", ObjectId(kwargs["offer_id"], "credit_offer")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Credit_offer_update_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("creator", ObjectId(kwargs["creator"], "account")),
                        ("offer_id", ObjectId(kwargs["offer_id"], "credit_offer")),
                        ("new_amount", Optional(Asset(kwargs["new_amount"]))),
                        ("new_interest_rate", Optional(Uint16(kwargs["new_interest_rate"]))),
                        ("extensions", Set([])),
                    ]
                )
            )


class Credit_offer_accept_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("acceptor", ObjectId(kwargs["acceptor"], "account")),
                        ("offer_id", ObjectId(kwargs["offer_id"], "credit_offer")),
                        ("amount", Asset(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


# Credit deal operations (tags 73-74, 76)
class Credit_deal_repay_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("borrower", ObjectId(kwargs["borrower"], "account")),
                        ("deal_id", ObjectId(kwargs["deal_id"], "credit_deal")),
                        ("amount", Asset(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Credit_deal_expired_operation(GrapheneObject):
    """Virtual operation - credit deal expired."""
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("deal_id", ObjectId(kwargs["deal_id"], "credit_deal")),
                    ]
                )
            )


class Credit_deal_update_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("borrower", ObjectId(kwargs["borrower"], "account")),
                        ("deal_id", ObjectId(kwargs["deal_id"], "credit_deal")),
                        ("new_amount", Optional(Asset(kwargs["new_amount"]))),
                        ("extensions", Set([])),
                    ]
                )
            )


# Liquidity pool update (tag 75)
class Liquidity_pool_update_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("pool_id", ObjectId(kwargs["pool_id"], "liquidity_pool")),
                        ("new_options", AssetOptions(kwargs["new_options"])),
                        ("extensions", Set([])),
                    ]
                )
            )


# Limit order update (tag 77)
class Limit_order_update_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("order_id", ObjectId(kwargs["order_id"], "limit_order")),
                        ("new_expiration", PointInTime(kwargs["new_expiration"])),
                        ("extensions", Set([])),
                    ]
                )
            )


# Recovery commitment (tag 80)
class Recovery_commitment_operation(GrapheneObject):
    """recovery_commitment_operation (BSIP-150 / WP-C2).

    Allows an account to set a recovery commitment for protected profile.
    Uses PQ recovery key and dual-family commitment hash.
    """
    def __init__(self, *args, **kwargs):
        from .pq.pq_format import PQ_FORMAT_CURRENT, pq_format
        from .pq.variants import PublicKeyVariant

        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            with pq_format(PQ_FORMAT_CURRENT):
                super().__init__(
                    OrderedDict(
                        [
                            ("fee", Asset(kwargs["fee"])),
                            ("account", ObjectId(kwargs["account"], "account")),
                            ("commitment", Sha256(kwargs["commitment"])),
                            (
                                "recovery_key",
                                (
                                    Optional(PublicKey(kwargs["recovery_key"]))
                                    if kwargs.get("recovery_key")
                                    else Optional(None)
                                ),
                            ),
                            ("guardian_approvals", Array([ObjectId(x, "account") for x in kwargs.get("guardian_approvals", [])])),
                            ("expiration", PointInTime(kwargs["expiration"])),
                            ("extensions", Set([])),
                        ]
                    )
                )


class Key_transfer_operation(GrapheneObject):
    """key_transfer_operation (BTS-KA-1 / Fork 3).

    Sender pays an amount of an asset to a 20-byte PQ key hash. No account is
    created; the chain lazily creates or credits exactly one key_balance_object
    per (key hash, asset) pair. The raw PQ public key is not published — only
    its hash rides the wire. An optional memo is ML-KEM-1024-encapsulated to the
    recipient key (BSIP-139 pq_ciphertext slot); classical from/to fields stay
    null on this op.
    """

    def __init__(self, *args, **kwargs):
        from .pq.pq_format import PQ_FORMAT_CURRENT, pq_format

        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            with pq_format(PQ_FORMAT_CURRENT):
                super().__init__(
                    OrderedDict(
                        [
                            ("fee", Asset(kwargs["fee"])),
                            ("from", ObjectId(kwargs["from"], "account")),
                            ("to_key_hash", Bytes(kwargs["to_key_hash"])),
                            ("amount", Asset(kwargs["amount"])),
                            (
                                "memo",
                                Optional(Memo(kwargs["memo"]))
                                if kwargs.get("memo")
                                else Optional(None)
                            ),
                            ("extensions", Set([])),
                        ]
                    )
                )


class Key_claim_operation(GrapheneObject):
    """key_claim_operation (BTS-KA-1 / Fork 3).

    The holder of the PQ private key sweeps one or more key balances into an
    existing account of their choice. Authorization is the PQ signature itself
    — the balance_claim_operation pattern. Fee: zero.
    """

    def __init__(self, *args, **kwargs):
        from .pq.pq_format import PQ_FORMAT_CURRENT, pq_format
        from .pq.variants import PublicKeyVariant

        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            with pq_format(PQ_FORMAT_CURRENT):
                super().__init__(
                    OrderedDict(
                        [
                            ("fee", Asset(kwargs["fee"])),
                            (
                                "deposit_to_account",
                                ObjectId(kwargs["deposit_to_account"], "account"),
                            ),
                            (
                                "balance_owner_key",
                                Optional(
                                    PublicKeyVariant(kwargs["balance_owner_key"])
                                )
                                if kwargs.get("balance_owner_key")
                                else Optional(None)
                            ),
                            (
                                "balances_to_claim",
                                Array([ObjectId(x, "key_balance") for x in kwargs["balances_to_claim"]]),
                            ),
                        ]
                    )
                )


class Key_account_create_operation(GrapheneObject):
    """key_account_create_operation (BTS-KA-1 / Fork 3).

    The holder atomically purchases the name attribute: registers a chosen name
    under the existing name rules, materializes a new account (the chain-assigned
    account_id is created here — both account_name and account_id are attributes
    purchased at this moment), binds owner/active authority to the PQ key, sweeps
    all key balances of that key into the new account, and pays the name fee
    either from the swept core balance or from an optional fee_paying_account.
    """

    def __init__(self, *args, **kwargs):
        from .pq.pq_format import PQ_FORMAT_CURRENT, pq_format
        from .pq.variants import PublicKeyVariant

        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            with pq_format(PQ_FORMAT_CURRENT):
                super().__init__(
                    OrderedDict(
                        [
                            ("fee", Asset(kwargs["fee"])),
                            ("name", String(kwargs["name"])),
                            (
                                "key",
                                PublicKeyVariant(kwargs["key"]),
                            ),
                            (
                                "fee_paying_account",
                                (
                                    Optional(ObjectId(kwargs["fee_paying_account"], "account"))
                                    if kwargs.get("fee_paying_account")
                                    else Optional(None)
                                ),
                            ),
                            ("extensions", Set([])),
                        ]
                    )
                )


class Attest_anchor_operation(GrapheneObject):
    """attest_anchor_operation (PWND / PQB merge).

    A witness attests to a state anchor record. The witness is the fee payer
    and is listed in both required authority sets, so authorization goes
    through PQB's PQ-aware verify_authority path. Carries a 65-byte compact
    signature over H(anchor_record_v1), matching core C++ and JS serializers.
    """

    def __init__(self, *args, **kwargs):
        from .pq.pq_format import PQ_FORMAT_CURRENT, pq_format

        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            with pq_format(PQ_FORMAT_CURRENT):
                super().__init__(
                    OrderedDict(
                        [
                            ("fee", Asset(kwargs["fee"])),
                            ("extensions", Set([])),
                            ("anchor_id", ObjectId(kwargs["anchor_id"], "state_anchor")),
                            ("witness", ObjectId(kwargs["witness"], "account")),
                            ("signature", _sig_bytes(kwargs.get("signature", b"\x00" * 65))),
                        ]
                    )
                )


class Dispute_anchor_operation(GrapheneObject):
    """dispute_anchor_operation (PWND / PQB merge).

    Disputes are not enabled — no proof format binds a dispute to the anchor
    commitment. Evaluator rejects unconditionally (fail closed). Tag 85 is
    reserved.
    """

    def __init__(self, *args, **kwargs):
        from .pq.pq_format import PQ_FORMAT_CURRENT, pq_format

        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            with pq_format(PQ_FORMAT_CURRENT):
                super().__init__(
                    OrderedDict(
                        [
                            ("fee", Asset(kwargs["fee"])),
                            ("extensions", Set([])),
                            ("anchor_id", ObjectId(kwargs["anchor_id"], "state_anchor")),
                            ("object_id", ObjectId(kwargs["object_id"])),
                            ("canonical_bytes", Bytes(kwargs["canonical_bytes"])),
                            (
                                "claimed_digest_contribution",
                                Bytes(kwargs["claimed_digest_contribution"]),
                            ),
                            ("disputing_account", ObjectId(kwargs["disputing_account"], "account")),
                        ]
                    )
                )


# Backward-compatibility aliases
Account_migrate_pq = Account_migrate_pq_operation
Unblind_to_pq_account = Unblind_to_pq_account_operation
Custom_operation = Custom
Attest_anchor = Attest_anchor_operation
Dispute_anchor = Dispute_anchor_operation


# =====================================================================
# Track-B operations (86-111): fail-closed, no evaluator registered.
# Carried as full code but rejected at push_transaction/proposal_create.
# Minimal serializers matching core C++ field order for wire compatibility.
# =====================================================================

class Oracle_create_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("owner", ObjectId(kwargs["owner"], "account")),
                        ("payload", Bytes(kwargs["payload"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Oracle_update_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("oracle_id", ObjectId(kwargs["oracle_id"], "oracle")),
                        ("owner", ObjectId(kwargs["owner"], "account")),
                        ("payload", Bytes(kwargs["payload"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Oracle_delete_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("oracle_id", ObjectId(kwargs["oracle_id"], "oracle")),
                        ("owner", ObjectId(kwargs["owner"], "account")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Oracle_publish_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("oracle_id", ObjectId(kwargs["oracle_id"], "oracle")),
                        ("payload", Bytes(kwargs["payload"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Reference_asset_create_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("issuer", ObjectId(kwargs["issuer"], "account")),
                        ("symbol", String(kwargs["symbol"])),
                        ("precision", UInt8(kwargs["precision"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Vault_register_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Vault_bond_lock_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("vault_id", ObjectId(kwargs["vault_id"], "vault")),
                        ("amount", Asset(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Oracle_bond_lock_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("oracle_id", ObjectId(kwargs["oracle_id"], "oracle")),
                        ("amount", Asset(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Oracle_bond_release_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("oracle_id", ObjectId(kwargs["oracle_id"], "oracle")),
                        ("amount", Asset(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Vault_challenge_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("challenger", ObjectId(kwargs["challenger"], "account")),
                        ("vault_id", ObjectId(kwargs["vault_id"], "vault")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Oracle_dispute_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("disputing_account", ObjectId(kwargs["disputing_account"], "account")),
                        ("oracle_id", ObjectId(kwargs["oracle_id"], "oracle")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Oracle_dispute_escalate_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("disputing_account", ObjectId(kwargs["disputing_account"], "account")),
                        ("oracle_id", ObjectId(kwargs["oracle_id"], "oracle")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Challenge_vote_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("voter", ObjectId(kwargs["voter"], "account")),
                        ("challenge_id", ObjectId(kwargs["challenge_id"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Vault_rotate_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("vault_id", ObjectId(kwargs["vault_id"], "vault")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Vault_bond_release_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("vault_id", ObjectId(kwargs["vault_id"], "vault")),
                        ("amount", Asset(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Vault_resolve_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("vault_id", ObjectId(kwargs["vault_id"], "vault")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Pair_freeze_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Winddown_claim_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("claimant", ObjectId(kwargs["claimant"], "account")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Oracle_fallback_set_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("owner", ObjectId(kwargs["owner"], "account")),
                        ("payload", Bytes(kwargs["payload"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Oracle_unfreeze_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("oracle_id", ObjectId(kwargs["oracle_id"], "oracle")),
                        ("owner", ObjectId(kwargs["owner"], "account")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Seasoning_verify_operation(GrapheneObject):
    """seasoning_verify_operation (tag 114) - Track-B, fail-closed.
    
    Requires verifier (account_id_type), pair (asset_id_type), and extensions.
    """
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("verifier", ObjectId(kwargs["verifier"], "account")),
                        ("pair", ObjectId(kwargs["pair"], "asset")),
                        ("extensions", Set([])),
                    ]
                )
            )


class Hybrid_mint_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("amount", Asset(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Hybrid_redeem_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("amount", Asset(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Offset_deposit_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("amount", Asset(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Offset_claim_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("amount", Asset(kwargs["amount"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Issuance_exit_request_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("account", ObjectId(kwargs["account"], "account")),
                        ("extensions", Set([])),
                    ]
                )
            )


# =====================================================================
# Stealth operations (112-116): active after committee activation.
# =====================================================================

class Stealth_transfer_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("asset_id", ObjectId(kwargs["asset_id"], "asset")),
                        ("proof_version", UInt8(kwargs["proof_version"])),
                        ("excess", Bytes(kwargs["excess"])),
                        ("inputs", Array([Stealth_ring_input(i) for i in kwargs["inputs"]])),
                        ("outputs", Array([Stealth_blind_output(i) for i in kwargs["outputs"]])),
                        ("extensions", Set([])),
                        ("per_output_openings", Bytes(kwargs["per_output_openings"]) if kwargs.get("per_output_openings") else Bytes(b"")),
                    ]
                )
            )


class Freeze_blind_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("voter", ObjectId(kwargs["voter"], "account")),
                        ("freeze", Bool(kwargs["freeze"])),
                        ("reason", String(kwargs["reason"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Turnstile_reproof_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Parity_review_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Stealth_explicit_spend_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("extensions", Set([])),
                    ]
                )
            )


# =====================================================================
# Stealth swap (117): RESERVED, fail-closed, no evaluator.
# Serializer retained for wire compatibility; no wallet builder method.
# =====================================================================

class Stealth_pool_exchange_operation(GrapheneObject):
    """stealth_pool_exchange_operation (tag 117) - RESERVED, fail-closed, no evaluator.
    
    Serializer retained for wire compatibility; no wallet builder method.
    Fields match core C++: fee, pool, amount_to_sell, min_to_receive,
    proof_version, excess, input, output, value_pin, extensions.
    Minimal dummy values used for wire fixtures; evaluator always rejects.
    """
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("pool", ObjectId(kwargs.get("pool", "1.10.0"), "liquidity_pool")),
                        ("amount_to_sell", Asset(kwargs.get("amount_to_sell", {"amount": 0, "asset_id": "1.3.0"}))),
                        ("min_to_receive", Asset(kwargs.get("min_to_receive", {"amount": 0, "asset_id": "1.3.0"}))),
                        ("proof_version", Uint8(kwargs.get("proof_version", 0))),
                        ("excess", Bytes(kwargs.get("excess", "00" * 32))),
                        ("input", Bytes(kwargs.get("input", "00" * 1))),
                        ("output", Bytes(kwargs.get("output", "00" * 1))),
                        ("value_pin", Bytes(kwargs.get("value_pin", ""))),
                        ("extensions", Set([])),
                    ]
                )
            )


# =====================================================================
# Track-B operations continued (118-125): fail-closed.
# =====================================================================

class Oracle_foreign_publish_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Accs_declare_gateway_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Accs_deactivate_gateway_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Accs_create_offer_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Accs_cancel_offer_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Accs_match_offer_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Accs_fulfill_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class Accs_claim_griefing_operation(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Asset(kwargs["fee"])),
                        ("extensions", Set([])),
                    ]
                )
            )


# Backward-compatibility aliases
Stealth_transfer = Stealth_transfer_operation
Freeze_blind = Freeze_blind_operation
Turnstile_reproof = Turnstile_reproof_operation
Parity_review = Parity_review_operation
Stealth_explicit_spend = Stealth_explicit_spend_operation
Stealth_pool_exchange = Stealth_pool_exchange_operation
Oracle_create = Oracle_create_operation
Oracle_update = Oracle_update_operation
Oracle_delete = Oracle_delete_operation
Oracle_publish = Oracle_publish_operation
Reference_asset_create = Reference_asset_create_operation
Vault_register = Vault_register_operation
Vault_bond_lock = Vault_bond_lock_operation
Oracle_bond_lock = Oracle_bond_lock_operation
Oracle_bond_release = Oracle_bond_release_operation
Vault_challenge = Vault_challenge_operation
Oracle_dispute = Oracle_dispute_operation
Oracle_dispute_escalate = Oracle_dispute_escalate_operation
Challenge_vote = Challenge_vote_operation
Vault_rotate = Vault_rotate_operation
Vault_bond_release = Vault_bond_release_operation
Vault_resolve = Vault_resolve_operation
Pair_freeze = Pair_freeze_operation
Winddown_claim = Winddown_claim_operation
Oracle_fallback_set = Oracle_fallback_set_operation
Oracle_unfreeze = Oracle_unfreeze_operation
Seasoning_verify = Seasoning_verify_operation
Hybrid_mint = Hybrid_mint_operation
Hybrid_redeem = Hybrid_redeem_operation
Offset_deposit = Offset_deposit_operation
Offset_claim = Offset_claim_operation
Issuance_exit_request = Issuance_exit_request_operation
Oracle_foreign_publish = Oracle_foreign_publish_operation
Accs_declare_gateway = Accs_declare_gateway_operation
Accs_deactivate_gateway = Accs_deactivate_gateway_operation
Accs_create_offer = Accs_create_offer_operation
Accs_cancel_offer = Accs_cancel_offer_operation
Accs_match_offer = Accs_match_offer_operation
Accs_fulfill = Accs_fulfill_operation
Accs_claim_griefing = Accs_claim_griefing_operation


fill_classmaps()
