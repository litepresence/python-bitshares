# -*- coding: utf-8 -*-
import hashlib
import json

from collections import OrderedDict

from graphenebase.objects import GrapheneObject
from graphenebase.objects import Operation as GrapheneOperation
from graphenebase.objects import isArgsThisClass, Asset
from graphenebase.types import Array, Bool, Bytes, Fixed_array, Id, Int16, Int64, Map
from graphenebase.types import ObjectId as GPHObjectId, varint
from graphenebase.types import (
    Optional,
    PointInTime,
    Set,
    Signature,
    Static_variant,
    String,
    Uint8,
    Uint16,
    Uint32,
    Uint64,
    Varint32,
    Void,
    VoteId,
    Ripemd160,
    Hash,
)

# Sha384 is not available in graphenebase.types; define locally for HTLC support.
class Sha384(Hash):
    def __init__(self, a):
        assert len(a) == 96, "Require 96 char long hex"
        super().__init__(a)


# BlindFactor (fc::sha256 aka blind_factor_type) serializes as raw 32 bytes
# without a varint length prefix, matching core C++ fc::sha256 serialization.
class BlindFactor:
    """Fixed 32-byte blind factor (SHA-256), serializes as raw bytes.

    Unlike Bytes/Hash types, this does NOT prepend a varint length prefix.
    Matches core: fc::sha256 (blind_factor_type) is packed as 32 raw bytes.
    """

    def __init__(self, a):
        assert len(a) == 64, "Require 64 char long hex (32 bytes)"
        self.data = a

    def __bytes__(self):
        from binascii import unhexlify
        return unhexlify(bytes(self.data, "utf-8"))

    def __json__(self):
        return str(self.data)

    def __str__(self):
        return str(self.data)


from .account import Address, PublicKey
from .objecttypes import object_type
from .operationids import operations

default_prefix = "BTS"

BlockId = Ripemd160


def _object_id_key(value) -> tuple:
    """Numeric sort key for an object id (``space.type.instance``)."""
    try:
        return tuple(int(part) for part in str(value).split("."))
    except (TypeError, ValueError):
        return (0, 0, 0)


def _binary(value) -> bytes:
    """Sort key for a key or address: its wire bytes when available."""
    try:
        return bytes(value)
    except TypeError:
        return str(value).encode()


class Operation(GrapheneOperation):
    """Need to overwrite a few attributes to load proper operations from bitshares."""

    module = "bitsharesbase.operations"
    operations = operations


class ObjectId(GPHObjectId):
    """Need to overwrite a few attributes to load proper object_types from bitshares.

    Serializes object_id as varint instance only, matching C++ core and JS serializer.
    C++ object_id<SpaceID,TypeID> is reflected with (instance) as unsigned_int (varint).
    JS protocol_id_type uses readVarint32/writeVarint32.
    """
    object_types = object_type

    def __bytes__(self):
        # Serialize only the instance as varint, matching C++ and JS wire format
        # C++ object_id<SpaceID,TypeID> is reflected with (instance) as unsigned_int (varint).
        # JS protocol_id_type uses readVarint32/writeVarint32.
        # Works with both installed graphenebase.ObjectId (has self.instance)
        # and the shim ObjectId (has self.value as "space.type.instance").
        if hasattr(self, 'instance'):
            return bytes(self.instance)
        instance = int(str(self.value).split('.')[-1]) if isinstance(self.value, str) else int(self.value)
        return varint(instance)


def AssetId(asset):
    return ObjectId(asset, "asset")


def AccountId(asset):
    return ObjectId(asset, "account")


class Memo(GrapheneObject):
    """Memo field supporting both legacy and PQ formats (BSIP-139).

    Legacy format (pre-PQ): from, to, nonce, message (secp256k1 ECIES)
    PQ format (post-PQ): version || sender_ek || kem_ct || nonce || aead_ct

    PQ wire format matches core's pq_memo_envelope::serialize():
    version(1) || sender_ek(1568) || kem_ct(1568) || nonce(12) || aead_ct
    sender_classical_pub, sender_key_id, recipient_key_id are metadata only
    and are NOT serialized to the wire.
    """
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            prefix = kwargs.pop("prefix", default_prefix)
            if "message" in kwargs and kwargs["message"]:
                # Legacy memo path
                super().__init__(
                    OrderedDict(
                        [
                            ("from", PublicKey(kwargs["from"], prefix=prefix)),
                            ("to", PublicKey(kwargs["to"], prefix=prefix)),
                            ("nonce", Uint64(int(kwargs["nonce"]))),
                            ("message", Bytes(kwargs["message"])),
                        ]
                    )
                )
            elif "sender_ek" in kwargs:
                # PQ memo path - canonical wire format matching core
                # version || sender_ek(1568) || kem_ct(1568) || nonce(12) || aead_ct
                sender_ek = kwargs["sender_ek"]
                kem_ct = kwargs["kem_ct"]
                nonce = kwargs["nonce"]
                aead_ct = kwargs["aead_ct"]

                # Store raw bytes directly - GrapheneObject.__bytes__ concatenates
                # bytes(values) without varint prefix, matching core's wire format.
                if isinstance(sender_ek, str):
                    sender_ek = bytes.fromhex(sender_ek)
                if isinstance(kem_ct, str):
                    kem_ct = bytes.fromhex(kem_ct)
                if isinstance(nonce, str):
                    nonce = bytes.fromhex(nonce)
                if isinstance(aead_ct, str):
                    aead_ct = bytes.fromhex(aead_ct)

                super().__init__(
                    OrderedDict(
                        [
                            ("version", Uint8(1)),
                            ("sender_ek", sender_ek),
                            ("kem_ct", kem_ct),
                            ("nonce", nonce),
                            ("aead_ct", aead_ct),
                        ]
                    )
                )
            else:
                super().__init__(None)


class Price(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [("base", Asset(kwargs["base"])), ("quote", Asset(kwargs["quote"]))]
                )
            )


class PriceFeed(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("settlement_price", Price(kwargs["settlement_price"])),
                        (
                            "maintenance_collateral_ratio",
                            Uint16(kwargs["maintenance_collateral_ratio"]),
                        ),
                        (
                            "maximum_short_squeeze_ratio",
                            Uint16(kwargs["maximum_short_squeeze_ratio"]),
                        ),
                        ("core_exchange_rate", Price(kwargs["core_exchange_rate"])),
                    ]
                )
            )


class PQGatedMap(GrapheneObject):
    """Wrapper that mirrors fc::raw::pq_gated<Map>:
    - In legacy format: emits zero bytes (empty map count = 0x00)
    - In current format: emits the wrapped map normally
    """

    def __init__(self, inner_map):
        self._inner_map = inner_map

    def __bytes__(self):
        from .pq.pq_format import get_pq_format, PQ_FORMAT_LEGACY
        if get_pq_format() == PQ_FORMAT_LEGACY:
            # Emit zero bytes (empty) in legacy format - no count byte.
            # Core's fc::raw::pq_gated emits zero bytes for the gated field
            # in legacy format, so Python must match exactly (AD-9-104).
            return b""
        return bytes(self._inner_map)

    def __json__(self):
        if hasattr(self._inner_map, "__json__"):
            return self._inner_map.__json__()
        entries = getattr(self._inner_map, "data", None)
        if entries is not None:
            out = []
            for key, weight in entries:
                if hasattr(key, "to_public_key_string"):
                    key_str = key.to_public_key_string()
                elif hasattr(key, "to_kem_string"):
                    key_str = key.to_kem_string()
                else:
                    key_str = str(key)
                out.append([key_str, getattr(weight, "data", weight)])
            return out
        return {}


class PQGatedVector(GrapheneObject):
    """Wrapper that mirrors fc::raw::pq_gated<Vector>:
    - In legacy format: emits zero bytes
    - In current format: emits the wrapped vector normally (varint32 count + elements)
    """

    def __init__(self, inner_vector):
        self._inner_vector = inner_vector

    def __bytes__(self):
        from .pq.pq_format import get_pq_format, PQ_FORMAT_LEGACY
        from graphenebase.types import Varint32
        if get_pq_format() == PQ_FORMAT_LEGACY:
            return b""
        # Write varint32 count + elements (matching C++/JS array wire format)
        count = len(self._inner_vector)
        varint = Varint32(count)
        return bytes(varint) + b"".join(bytes(item) for item in self._inner_vector)

    def __json__(self):
        if hasattr(self._inner_vector, "__json__"):
            return self._inner_vector.__json__()
        return []


class PQGatedValue(GrapheneObject):
    """Wrapper that mirrors fc::raw::pq_gated<optional<T>> for a single value:
    - In legacy format: emits zero bytes (nothing)
    - In current format: emits the wrapped value's bytes if present, else nothing
    """

    def __init__(self, inner_value):
        self._inner_value = inner_value

    def __bytes__(self):
        from .pq.pq_format import get_pq_format, PQ_FORMAT_LEGACY
        if get_pq_format() == PQ_FORMAT_LEGACY or self._inner_value is None:
            return b""
        return bytes(self._inner_value)

    def __json__(self):
        if self._inner_value is None:
            return None
        if hasattr(self._inner_value, "__json__"):
            return self._inner_value.__json__()
        return self._inner_value


class Permission(GrapheneObject):
    """An account authority, byte-identical to core's ``graphene::protocol::authority``.

    Core layout: ``weight_threshold``, ``account_auths``, ``key_auths``,
    ``address_auths``, then the PQ-gated ``pq_key_auths``. The gated field
    emits zero bytes in legacy format, so historical authority bytes are
    unchanged.

    ``key_auths`` accepts either a legacy public key or a
    :class:`~bitsharesbase.pq.variants.PublicKeyVariant`. PQ variants are
    moved to ``pq_key_auths``; the legacy map never carries a PQ key (S-1).
    """

    def __init__(self, *args, **kwargs):
        from .pq.pq_format import PQ_FORMAT_CURRENT, get_pq_format
        from .pq.variants import PublicKeyVariant

        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            prefix = kwargs.pop("prefix", default_prefix)

            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            account_auths = sorted(
                (
                    (ObjectId(e[0], "account"), Uint16(e[1]))
                    for e in kwargs.get("account_auths", [])
                ),
                key=lambda pair: _object_id_key(pair[0]),
            )

            classical_keys = []
            pq_keys = []
            for entry in kwargs.get("key_auths", []):
                if isinstance(entry, (tuple, list)):
                    key = entry[0]
                    weight = entry[1] if len(entry) > 1 else 1
                else:
                    key = entry
                    weight = 1
                if isinstance(key, PublicKeyVariant):
                    pq_keys.append((key, Uint16(weight)))
                else:
                    classical_keys.append(
                        (PublicKey(key, prefix=prefix), Uint16(weight))
                    )

            # Also accept explicit pq_key_auths (e.g., from CLI migrate command).
            # Each entry is [PublicKeyVariant or [tag, data], weight].
            for entry in kwargs.get("pq_key_auths", []):
                if isinstance(entry, (tuple, list)):
                    key = entry[0]
                    weight = entry[1] if len(entry) > 1 else 1
                else:
                    key = entry
                    weight = 1
                if not isinstance(key, PublicKeyVariant):
                    key = PublicKeyVariant.from_object(key)
                pq_keys.append((key, Uint16(weight)))

            # Core's public_key_type::operator< (types.cpp:78-81) orders keys
            # by address hash: address(p1) < address(p2) = ripemd160(sha512(key)).
            # (C++ address.cpp:80-83: addr = ripemd160(sha512(key.data(), key.size())).)
            # Python sorts classical keys by the same address hash so the encoder
            # produces byte-identical authority bytes for multi-key classical
            # authorities (matches C++ wire format).
            classical_keys.sort(
                key=lambda pair: hashlib.new(
                    "ripemd160", hashlib.sha512(bytes(pair[0])).digest()
                ).digest()
            )
            pq_keys.sort(key=lambda pair: (pair[0].type, pair[0].data))

            address_auths = sorted(
                (
                    (Address(e[0], prefix=prefix), Uint16(e[1]))
                    for e in kwargs.get("address_auths", [])
                ),
                key=lambda pair: _binary(pair[0]),
            )

            # Core always uses Uint32 for weight_threshold and Uint16 for map
            # weights regardless of pq_format. Only pq_key_auths is format-gated.
            weight_type = Uint32
            key_weight_type = Uint16

            fields = [
                ("weight_threshold", weight_type(int(kwargs["weight_threshold"]))),
                ("account_auths", Map([[k, w] for k, w in account_auths])),
                ("key_auths", Map([[k, w] for k, w in classical_keys])),
                ("address_auths", Map([[k, w] for k, w in address_auths])),
                ("pq_key_auths", PQGatedMap(Map([[k, w] for k, w in pq_keys]))),
            ]
            super().__init__(OrderedDict(fields))


class PublicKeyWeightPair(GrapheneObject):
    """``std::pair<public_key_type, weight_type>``.

    Core's ``account_migrate_pq_operation.owner_address_keys`` and
    ``active_address_keys`` carry these pairs to replace ``address_auths``
    when ``migrate_address_auths`` is true.
    A pair packs as the key then the weight, with no tag or length prefix.
    """

    def __init__(self, key, weight=1):
        super().__init__(
            OrderedDict(
                [
                    ("key", PublicKey(key)),
                    ("weight", Uint16(int(weight))),
                ]
            )
        )


class PQPublicKeyWeightPair(GrapheneObject):
    """``std::pair<pq_public_key_type, weight_type>``.

    Core's ``account_migrate_pq_operation.pq_address_keys`` carries these
    pairs to replace ``address_auths`` when ``migrate_address_auths`` is
    true and the replacement keys are post-quantum.
    A pair packs as the PQ key (tag + data) then the weight, with no
    tag or length prefix beyond the PQ key's own tag byte.
    """

    def __init__(self, key, weight=1):
        from .pq.variants import PublicKeyVariant
        super().__init__(
            OrderedDict(
                [
                    ("key", PublicKeyVariant(key)),
                    ("weight", Uint16(int(weight))),
                ]
            )
        )


class ProtectedProfile(GrapheneObject):
    """Protected account profile (Fork 2, opt-in)."""
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("owner_change_delay_sec", Uint32(kwargs.get("owner_change_delay_sec", 604800))),
                        ("recovery_contest_period_sec", Uint32(kwargs.get("recovery_contest_period_sec", 86400))),
                        ("guardians", Array([ObjectId(x, "account") for x in kwargs.get("guardians", [])])),
                        ("vault_mode", Bool(kwargs.get("vault_mode", False))),
                        ("light_profile", Bool(kwargs.get("light_profile", False))),
                    ]
                )
            )


class AccountOptions(GrapheneObject):
    def __init__(self, *args, **kwargs):
        # Allow for overwrite of prefix
        prefix = kwargs.pop("prefix", default_prefix)

        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            # remove dublicates
            kwargs["votes"] = list(set(kwargs["votes"]))
            # Sort votes
            kwargs["votes"] = sorted(
                kwargs["votes"], key=lambda x: float(x.split(":")[1])
            )
            # BTS-PQ-1: PQ-gated fields
            pq_memo_key = PQGatedValue(None)
            pq_protected_profile = PQGatedValue(None)
            if "pq_memo_key" in kwargs and kwargs["pq_memo_key"]:
                from bitsharesbase.pq.variants import PublicKeyVariant
                pq_memo_key = PQGatedValue(PublicKeyVariant(kwargs["pq_memo_key"]))
            if "pq_protected_profile" in kwargs and kwargs["pq_protected_profile"]:
                pq_protected_profile = PQGatedValue(
                    ProtectedProfile(kwargs["pq_protected_profile"])
                )

            super().__init__(
                OrderedDict(
                    [
                        ("memo_key", PublicKey(kwargs["memo_key"], prefix=prefix)),
                        (
                            "voting_account",
                            ObjectId(kwargs["voting_account"], "account"),
                        ),
                        ("num_witness", Uint16(kwargs["num_witness"])),
                        ("num_committee", Uint16(kwargs["num_committee"])),
                        ("votes", Array([VoteId(o) for o in kwargs["votes"]])),
                        ("extensions", Set([])),
                        ("pq_memo_key", pq_memo_key),
                        ("pq_protected_profile", pq_protected_profile),
                    ]
                )
            )


class AssetOptions(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("max_supply", Int64(kwargs["max_supply"])),
                        ("market_fee_percent", Uint16(kwargs["market_fee_percent"])),
                        ("max_market_fee", Int64(kwargs["max_market_fee"])),
                        ("issuer_permissions", Uint16(kwargs["issuer_permissions"])),
                        ("flags", Uint16(kwargs["flags"])),
                        ("core_exchange_rate", Price(kwargs["core_exchange_rate"])),
                        (
                            "whitelist_authorities",
                            Array(
                                [
                                    ObjectId(x, "account")
                                    for x in kwargs["whitelist_authorities"]
                                ]
                            ),
                        ),
                        (
                            "blacklist_authorities",
                            Array(
                                [
                                    ObjectId(x, "account")
                                    for x in kwargs["blacklist_authorities"]
                                ]
                            ),
                        ),
                        (
                            "whitelist_markets",
                            Array(
                                [
                                    ObjectId(x, "asset")
                                    for x in kwargs["whitelist_markets"]
                                ]
                            ),
                        ),
                        (
                            "blacklist_markets",
                            Array(
                                [
                                    ObjectId(x, "asset")
                                    for x in kwargs["blacklist_markets"]
                                ]
                            ),
                        ),
                        ("description", String(kwargs["description"])),
                        ("extensions", Set([])),
                    ]
                )
            )


class BitAssetOptions(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("feed_lifetime_sec", Uint32(kwargs["feed_lifetime_sec"])),
                        ("minimum_feeds", Uint8(kwargs["minimum_feeds"])),
                        (
                            "force_settlement_delay_sec",
                            Uint32(kwargs["force_settlement_delay_sec"]),
                        ),
                        (
                            "force_settlement_offset_percent",
                            Uint16(kwargs["force_settlement_offset_percent"]),
                        ),
                        (
                            "maximum_force_settlement_volume",
                            Uint16(kwargs["maximum_force_settlement_volume"]),
                        ),
                        (
                            "short_backing_asset",
                            ObjectId(kwargs["short_backing_asset"], "asset"),
                        ),
                        ("extensions", Set([])),
                    ]
                )
            )


class Worker_initializer(Static_variant):
    def __init__(self, o):
        class Burn_worker_initializer(GrapheneObject):
            def __init__(self, kwargs):
                super().__init__(OrderedDict([]))

        class Refund_worker_initializer(GrapheneObject):
            def __init__(self, kwargs):
                super().__init__(OrderedDict([]))

        class Vesting_balance_worker_initializer(GrapheneObject):
            def __init__(self, *args, **kwargs):
                if isArgsThisClass(self, args):
                    self.data = args[0].data
                else:
                    if len(args) == 1 and len(kwargs) == 0:
                        kwargs = args[0]
                    super().__init__(
                        OrderedDict(
                            [
                                (
                                    "pay_vesting_period_days",
                                    Uint16(kwargs["pay_vesting_period_days"]),
                                )
                            ]
                        )
                    )

        id = o[0]
        if id == 0:
            data = Refund_worker_initializer(o[1])
        elif id == 1:
            data = Vesting_balance_worker_initializer(o[1])
        elif id == 2:
            data = Burn_worker_initializer(o[1])
        else:
            raise ValueError("Unknown {}".format(self.__class__.name))
        super().__init__(data, id)


class SpecialAuthority(Static_variant):
    def __init__(self, o):
        class No_special_authority(GrapheneObject):
            def __init__(self, kwargs):
                super().__init__(OrderedDict([]))

        class Top_holders_special_authority(GrapheneObject):
            def __init__(self, kwargs):
                super().__init__(
                    OrderedDict(
                        [
                            ("asset", ObjectId(kwargs["asset"], "asset")),
                            ("num_top_holders", Uint8(kwargs["num_top_holders"])),
                        ]
                    )
                )

        id = o[0]
        if id == 0:
            data = No_special_authority(o[1])
        elif id == 1:
            data = Top_holders_special_authority(o[1])
        else:
            raise Exception("Unknown SpecialAuthority")
        super().__init__(data, id)


class Blind_input(GrapheneObject):
    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("commitment", Bytes(kwargs["commitment"])),
                        ("owner", Permission(kwargs["owner"])),
                    ]
                )
            )


class Extension(Array):
    def __init__(self, *args, **kwargs):
        self.json = {}
        a = []
        for key, value in kwargs.items():
            self.json.update({key: value})
        for arg in args:
            if isinstance(arg, dict):
                self.json.update(arg)

        for index, extension in enumerate(self.sorted_options):
            name = extension[0]
            klass = extension[1]
            for key, value in self.json.items():
                if key.lower() == name.lower():
                    a.append(Static_variant(klass(value), index))
        super().__init__(a)

    def __str__(self):
        """We overload the __str__ function because the json representation is different
        for extensions."""
        return json.dumps(self.json)


class AccountCreateExtensions(Extension):
    class Null_ext(GrapheneObject):
        def __init__(self, *args, **kwargs):
            super().__init__(OrderedDict([]))

    class Buyback_options(GrapheneObject):
        def __init__(self, *args, **kwargs):
            kwargs.update(args[0])
            super().__init__(
                OrderedDict(
                    [
                        ("asset_to_buy", ObjectId(kwargs["asset_to_buy"], "asset")),
                        (
                            "asset_to_buy_issuer",
                            ObjectId(kwargs["asset_to_buy_issuer"], "account"),
                        ),
                        (
                            "markets",
                            Array([ObjectId(x, "asset") for x in kwargs["markets"]]),
                        ),
                    ]
                )
            )

    sorted_options = [
        ("null_ext", Null_ext),
        ("owner_special_authority", SpecialAuthority),
        ("active_special_authority", SpecialAuthority),
        ("buyback_options", Buyback_options),
    ]


class CallOrderExtension(Extension):
    def targetCollateralRatio(value):
        if value:
            return Uint16(value)
        else:
            return None

    sorted_options = [("target_collateral_ratio", targetCollateralRatio)]


class AssertPredicate(Static_variant):
    def __init__(self, o):
        class Account_name_eq_lit_predicate(GrapheneObject):
            def __init__(self, *args, **kwargs):
                kwargs.update(args[0])
                super().__init__(
                    OrderedDict(
                        [
                            ("account_id", ObjectId(kwargs["account_id"], "account")),
                            ("name", String(kwargs["name"])),
                        ]
                    )
                )

        class Asset_symbol_eq_lit_predicate(GrapheneObject):
            def __init__(self, *args, **kwargs):
                kwargs.update(args[0])
                super().__init__(
                    OrderedDict(
                        [
                            ("asset_id", ObjectId(kwargs["asset_id"], "asset")),
                            ("symbol", String(kwargs["symbol"])),
                        ]
                    )
                )

        class Block_id_predicate(GrapheneObject):
            def __init__(self, *args, **kwargs):
                kwargs.update(args[0])
                super().__init__(OrderedDict([("id", BlockId(kwargs["id"]))]))

        id = o[0]
        if id == 0:
            data = Account_name_eq_lit_predicate(o[1])
        elif id == 1:
            data = Asset_symbol_eq_lit_predicate(o[1])
        elif id == 2:
            data = Block_id_predicate(o[1])
        else:
            raise ValueError("Unknown {}".format(self.__class__.name))
        super().__init__(data, id)
