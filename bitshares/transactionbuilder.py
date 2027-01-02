# -*- coding: utf-8 -*-
import hashlib
import struct
from graphenebase.types import varint
from graphenebase.ecdsa import sign_message
from graphenecommon.transactionbuilder import (
    TransactionBuilder as GrapheneTransactionBuilder,
    ProposalBuilder as GrapheneProposalBuilder,
)

from bitsharesbase import operations
from bitsharesbase.account import PrivateKey, PublicKey
from bitsharesbase.objects import Operation
from bitsharesbase.signedtransactions import Signed_Transaction
from bitsharesbase.operations import (
    Account_migrate_pq,
    Key_to_key_transfer_operation,
    Key_to_blind_transfer_operation,
    Blind_to_key_transfer_operation,
    Key_to_account_transfer_operation,
)
from bitsharesbase.pq.variants import (
    PublicKeyVariant,
    SignatureVariant,
    KEY_TYPE_MLDSA_87,
    SIG_TYPE_HYBRID,
)
from bitsharesbase.pq.fees import (
    compute_pq_signature_data_fee,
    DEFAULT_PQ_SIGNATURE_DATA_FEE,
)
from bitsharesbase.pq.authority import (
    potential_signatures_pq,
    required_signatures_pq,
    verify_account_authority as _verify_account_authority,
)
from bitsharesbase.pq.registry import get_backend
from bitsharesbase.pq.memo import encode_memo
from bitsharesbase.pq.receive_code import verify_receive_code
from bitsharesbase.pq.pq_format import pq_format, PQ_FORMAT_CURRENT

from .amount import Amount
from .asset import Asset
from .account import Account
from .instance import BlockchainInstance


# ---- PQ digest helpers (BSIP-147) ------------------------------------------

PQ_HYBRID_DOMAIN = b"BTS-PQ-HYBRID/v1"


def _pq_key_id(pk_variant: PublicKeyVariant) -> bytes:
    """key_id = SHA-384(tag || key_data)[:32] per Spec F.1 / core pq_key.cpp."""
    buf = bytes([pk_variant.type]) + bytes(pk_variant.data)
    return hashlib.sha384(buf).digest()[:32]


def _pq_key_ref(pk_variant: PublicKeyVariant) -> bytes:
    """key_ref = key_id = SHA-384(tag || key_data)[:32] — matches core's key_id."""
    return _pq_key_id(pk_variant)


def _pq_leg_digest(chain_id: bytes, tx_digest: bytes) -> bytes:
    """PQ base digest = SHA-256(pack("BTS-PQ-HYBRID/v1") || pack(chain_id) || pack(tx_digest)).

    Matches C++ transaction::pq_leg_digest() exactly (BSIP-147).
    pack() for a string = varint length prefix + raw bytes; pack() for fc::sha256
    types = raw 32 bytes. Excludes pq_signatures (pq_gated field) by packing in
    legacy format. Per-key key_id is added by check_authority() for each PQ
    signature.
    """
    domain = b"BTS-PQ-HYBRID/v1"
    packed = varint(len(domain)) + domain + chain_id + tx_digest
    return hashlib.sha256(packed).digest()


def _pq_per_key_digest(base_digest: bytes, key_ref: bytes) -> bytes:
    """Per-key PQ digest = SHA-256(pack(base_digest) || pack(key_ref)).

    Matches C++ check_authority() per-key digest construction. Both inputs are
    raw 32-byte values packed with no length prefix.
    """
    return hashlib.sha256(base_digest + key_ref).digest()


def _pq_hybrid_leg_digest(
    chain_id: bytes,
    tx_digest: bytes,
    classical_sig_bytes: bytes,
    key_ref: bytes,
) -> bytes:
    """Hybrid leg digest = SHA-384(domain || chain_id || tx_digest || classical_sig || key_ref).

    Matches C++ ``pq_signature_store::hybrid_leg_digest()`` exactly
    (libraries/protocol/src/pq_authorization.cpp)::

        SHA-384("BTS-PQ-HYBRID/v1" || chain_id(32) || tx_digest(32)
                || classical_sig(raw) || key_ref(32))

    All inputs are raw bytes with NO length prefixes: the domain literal is
    written raw (``sizeof - 1`` bytes, no NUL), then chain_id, tx_digest,
    classical_sig and key_ref are concatenated as-is. Returns the full
    48-byte SHA-384 digest with no truncation. The C++ verifier truncates to
    32 bytes when binding into the PQ leg; this helper returns the full digest
    so callers choose the truncation.
    """
    return hashlib.sha384(
        PQ_HYBRID_DOMAIN + chain_id + tx_digest + classical_sig_bytes + key_ref
    ).digest()


# ---- Canonical PQ sidechain message packing (BSIP-141 / Spec §F.3) ---------
#
# C++ core verifies each PQ sidechain operation's ML-DSA-87 signature over an
# operation-specific canonical message:
#
#   op 91 key_to_key_transfer:
#     varint(18) || "BTS-PQ-K2K/v1" || from(20B) || to(20B) || amount(i64 LE)
#     || fee.asset_id(varint) || fee.amount(i64 LE) || from_nonce(u64 LE)
#
#   op 92 key_to_blind_transfer:
#     varint(18) || "BTS-PQ-K2B/v1" || from(20B) || amount(i64 LE)
#     || blinding_factor(32B) || fee.asset_id(varint) || fee.amount(i64 LE)
#     || from_nonce(u64 LE)
#
#   op 94 key_to_account_transfer:
#     varint(18) || "BTS-PQ-K2A/v1" || from(20B) || to(varint instance)
#     || amount(i64 LE) || fee.asset_id(varint) || fee.amount(i64 LE)
#     || from_nonce(u64 LE)
#
# Op 93 blind_to_key_transfer binds fee.asset_id through the input-asset
# check (input.asset_id == fee.asset_id), not in the signed message.
#------------------------------------------------------------------------------


def _pack_sidechain_message(op_id: int, op) -> bytes:
    """Build the canonical signing message for a PQ sidechain operation,
    byte-identical to C++ core's fc::raw::pack sequence.

    Args:
        op_id: Chain operation id (91, 92, or 94)
        op: GrapheneObject operation instance (op[1] of an Operation pair)

    Returns:
        Canonical message bytes to sign with ML-DSA-87.
    """
    parts = [varint(18)]

    if op_id == 91:  # key_to_key_transfer
        parts.append(b"BTS-PQ-K2K/v1")
        parts.append(bytes.fromhex(op["from"].data))
        parts.append(bytes.fromhex(op["to"].data))
        parts.append(struct.pack("<q", op["amount"].data))
        parts.append(varint(int(str(op["fee"]["asset_id"].instance))))
        parts.append(struct.pack("<q", op["fee"]["amount"].data))
        parts.append(struct.pack("<Q", op["from_nonce"].data))

    elif op_id == 92:  # key_to_blind_transfer
        parts.append(b"BTS-PQ-K2B/v1")
        parts.append(bytes.fromhex(op["from"].data))
        # op.amount is Asset {amount, asset_id} in Python now, matching C++ asset
        parts.append(struct.pack("<q", op["amount"]["amount"].data))
        parts.append(varint(int(str(op["amount"]["asset_id"].instance))))
        parts.append(bytes.fromhex(op["blinding_factor"].data))
        parts.append(varint(int(str(op["fee"]["asset_id"].instance))))
        parts.append(struct.pack("<q", op["fee"]["amount"].data))
        parts.append(struct.pack("<Q", op["from_nonce"].data))

    elif op_id == 94:  # key_to_account_transfer
        parts.append(b"BTS-PQ-K2A/v1")
        parts.append(bytes.fromhex(op["from"].data))
        parts.append(varint(int(str(op["to"].instance))))
        parts.append(struct.pack("<q", op["amount"].data))
        parts.append(varint(int(str(op["fee"]["asset_id"].instance))))
        parts.append(struct.pack("<q", op["fee"]["amount"].data))
        parts.append(struct.pack("<Q", op["from_nonce"].data))

    else:
        raise ValueError(
            f"_pack_sidechain_message: unsupported op id {op_id}"
        )

    return b"".join(parts)


@BlockchainInstance.inject
class ProposalBuilder(GrapheneProposalBuilder):
    """
    Proposal Builder allows us to construct an independent Proposal that may later be
    added to an instance ot TransactionBuilder.

    :param str proposer: Account name of the proposing user
    :param int proposal_expiration: Number seconds until the proposal is
        supposed to expire
    :param int proposal_review: Number of seconds for review of the
        proposal
    :param .transactionbuilder.TransactionBuilder: Specify
        your own instance of transaction builder (optional)
    :param instance blockchain_instance: Blockchain instance
    """

    def define_classes(self):
        self.operation_class = Operation
        self.operations = operations
        self.account_class = Account


@BlockchainInstance.inject
class TransactionBuilder(GrapheneTransactionBuilder):
    """This class simplifies the creation of transactions by adding operations and
    signers.

    Extends the graphene builder with post-quantum paths:

    * ``add_pq_signature`` attaches an ML-DSA / SLH-DSA ``SignatureVariant``
      (PQ signatures are not recoverable, so they are stored separately from
      the legacy 65-byte secp256k1 signatures).
    * ``add_account_migrate_pq_operation`` builds an account_migrate_pq
      operation that atomically rotates an account's owner/active authorities
      to PQ keys (proposal-compatible).
    * ``add_signer`` accepts a ``PublicKeyVariant`` to record a PQ signer
      whose signature is attached later via ``add_pq_signature``.
    """

    def define_classes(self):
        self.account_class = Account
        self.asset_class = Asset
        self.operation_class = Operation
        self.operations = operations
        self.privatekey_class = PrivateKey
        self.publickey_class = PublicKey
        self.signed_transaction_class = Signed_Transaction
        self.amount_class = Amount

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.pq_signatures = []
        self.pq_signers = []
        self.signed = False

    def clear(self):
        super().clear()
        self.pq_signatures = []
        self.pq_signers = []
        self.signed = False

    # ---- PQ signature handling -------------------------------------------

    def add_pq_signature(self, signature):
        """Attach a post-quantum ``SignatureVariant`` to this transaction.

        PQ signatures are stored separately from the legacy
        ``signed_transaction.signatures`` (65-byte secp256k1) array because
        the wire format for variant signatures lands with WP-C2.
        """
        if not isinstance(signature, SignatureVariant):
            raise TypeError("add_pq_signature requires a SignatureVariant")
        if self.signed:
            raise RuntimeError("cannot add PQ signature after signing")
        self.pq_signatures.append(signature)
        return self

    def calculate_pq_signature_data_fee(
        self,
        fee_per_byte: int = DEFAULT_PQ_SIGNATURE_DATA_FEE,
        legacy_threshold_bytes: int = 65,
    ) -> int:
        """Calculate PQ signature-data fee for all attached PQ signatures.

        Parameters
        ----------
        fee_per_byte: Chain parameter ``pq_signature_data_fee``.
        legacy_threshold_bytes: Free byte allowance per transaction
            (65 = one legacy compact signature).

        Returns
        -------
        int
            Required PQ signature-data fee in base fee units.
        """
        total_sig_bytes = sum(len(sig.sig) for sig in self.pq_signatures)
        return compute_pq_signature_data_fee(
            total_sig_bytes, fee_per_byte, legacy_threshold_bytes
        )

    def add_signer(self, account, permission="active"):
        """Register a signer for the transaction.

        A ``PublicKeyVariant`` (post-quantum key) is recorded as a PQ signer
        intent; the actual PQ signature is attached later via
        ``add_pq_signature``. Any other value (account name, WIF, legacy
        public key) is handled by the graphene builder as usual.
        """
        if isinstance(account, PublicKeyVariant):
            self.pq_signers.append(account)
            return self
        return super().add_signer(account, permission)

    # ---- account_migrate_pq ----------------------------------------------

    @staticmethod
    def _norm_pq_key(key):
        """Normalize a PQ key input to a PublicKeyVariant.

        Accepts a PublicKeyVariant, a base58 string (BTSMLD/BTSKEM/legacy),
        or a ``(type, data)`` pair.
        """
        if isinstance(key, PublicKeyVariant):
            return key
        if isinstance(key, str):
            return PublicKeyVariant.from_public_key_string(key)
        if isinstance(key, (tuple, list)) and len(key) == 2:
            return PublicKeyVariant(key)
        raise ValueError(
            "PQ key must be a PublicKeyVariant, base58 string, or (type, data)"
        )

    def add_account_migrate_pq_operation(self, account, options=None):
        """Build and append an account_migrate_pq operation.

        :param str account: account id or name (1.2.x)
        :param dict options: ``{owner?, active?, new_memo_key?,
          migrate_address_auths?, fee?}``. ``owner`` / ``active`` are optional
          authority dicts with ``weight_threshold``, ``account_auths``,
          ``key_auths``. ``new_memo_key`` is a PQ public key variant.
          ``migrate_address_auths`` is a bool (default False).
        """
        options = options or {}

        op = Account_migrate_pq(
            {
                "fee": options.get("fee", {"amount": 0, "asset_id": "1.3.0"}),
                "account": account,
                "owner": options.get("owner"),
                "active": options.get("active"),
                "new_memo_key": options.get("new_memo_key"),
                "migrate_address_auths": options.get("migrate_address_auths", False),
                "extensions": [],
            }
        )
        # Append the operation instance; the graphene serializer derives the
        # operation id from the class name (account_migrate_pq) at wire time.
        self.appendOps([op])
        self.signed = False
        return self

    # ---- PQ key sidepath operations (BSIP-158, ops 91-94) ----

    def add_key_to_key_transfer_operation(
        self, from_key, to_key_hash, amount, asset, from_nonce
    ):
        """Build and append a key_to_key_transfer operation (op 91).

        :param from_key: source PQ public key (PublicKeyVariant, BTSMLD
          base58 string, or ``(type, data)`` pair).
        :param str to_key_hash: destination key hash (hex string).
        :param int amount: transfer amount.
        :param str asset: fee asset id (e.g. ``1.3.0``).
        :param int from_nonce: sender nonce.
        :return: self
        """
        from_key_variant = self._norm_pq_key(from_key)
        from_hash = (
            hashlib.sha384(b"\x00" + bytes(from_key_variant.data))
            .digest()[:20]
            .hex()
        )
        op = Key_to_key_transfer_operation(
            {
                "fee": {"amount": 0, "asset_id": asset},
                "from": from_hash,
                "from_key": from_key_variant,
                "to": to_key_hash,
                "amount": amount,
                "from_nonce": from_nonce,
                "signature": b"",
            }
        )
        self.appendOps([op])
        self.signed = False
        return self

    def add_key_to_blind_transfer_operation(
        self, from_key, amount, asset, blinding_factor, outputs, from_nonce
    ):
        """Build and append a key_to_blind_transfer operation (op 92).

        :param from_key: source PQ public key (PublicKeyVariant, BTSMLD
          base58 string, or ``(type, data)`` pair).
        :param int amount: transfer amount.
        :param str asset: fee and transfer asset id (e.g. ``1.3.0``).
        :param blinding_factor: 32-byte blinding factor (bytes or hex).
        :param outputs: list of blinded output dicts.
        :param int from_nonce: sender nonce.
        :return: self
        """
        from_key_variant = self._norm_pq_key(from_key)
        from_hash = (
            hashlib.sha384(b"\x00" + bytes(from_key_variant.data))
            .digest()[:20]
            .hex()
        )
        op = Key_to_blind_transfer_operation(
            {
                "fee": {"amount": 0, "asset_id": asset},
                "from": from_hash,
                "from_key": from_key_variant,
                "amount": {"amount": amount, "asset_id": asset},
                "blinding_factor": blinding_factor,
                "outputs": outputs,
                "from_nonce": from_nonce,
                "signature": b"",
            }
        )
        self.appendOps([op])
        self.signed = False
        return self

    def add_blind_to_key_transfer_operation(
        self, inputs, to_key, to_key_hash, amount, excess, to_nonce
    ):
        """Build and append a blind_to_key_transfer operation (op 93).

        This operation has NO signature field: it is bound by recovery
        proofs and the conservation kernel rather than ML-DSA signing.

        :param inputs: list of spend input dicts.
        :param to_key: destination PQ public key (PublicKeyVariant, BTSMLD
          base58 string, or ``(type, data)`` pair).
        :param str to_key_hash: destination key hash (Ripemd160, hex string).
        :param int amount: transfer amount.
        :param str excess: conservation kernel excess (Sha256, hex string).
        :param int to_nonce: recipient nonce.
        :return: self
        """
        op = Blind_to_key_transfer_operation(
            {
                "fee": {"amount": 0, "asset_id": "1.3.0"},
                "inputs": inputs,
                "to_key": self._norm_pq_key(to_key),
                "to": to_key_hash,
                "amount": amount,
                "excess": excess,
                "to_nonce": to_nonce,
            }
        )
        self.appendOps([op])
        self.signed = False
        return self

    def add_key_to_account_transfer_operation(
        self, from_key, to_account, amount, asset, from_nonce
    ):
        """Build and append a key_to_account_transfer operation (op 94).

        :param from_key: source PQ public key (PublicKeyVariant, BTSMLD
          base58 string, or ``(type, data)`` pair).
        :param str to_account: destination account id or name.
        :param int amount: transfer amount.
        :param str asset: fee asset id (e.g. ``1.3.0``).
        :param int from_nonce: sender nonce.
        :return: self
        """
        from_key_variant = self._norm_pq_key(from_key)
        from_hash = (
            hashlib.sha384(b"\x00" + bytes(from_key_variant.data))
            .digest()[:20]
            .hex()
        )
        op = Key_to_account_transfer_operation(
            {
                "fee": {"amount": 0, "asset_id": asset},
                "from": from_hash,
                "from_key": from_key_variant,
                "to": to_account,
                "amount": amount,
                "from_nonce": from_nonce,
                "signature": b"",
            }
        )
        self.appendOps([op])
        self.signed = False
        return self

    # ---- PQ signing ---------------------------------------------------------

    def sign_pq_sidechain_operations(self, wallet=None) -> None:
        """Sign every PQ sidechain operation (ops 91, 92, 94) with ML-DSA-87
        over its operation-specific canonical message, matching C++ core consensus.

        fee.asset_id is bound in the signed message, preventing cross-asset fee
        tampering (B-2 remediation). Signatures are raw ML-DSA-87 (tag 0), stored
        in each op's ``signature`` field.

        Args:
            wallet: WalletV2 instance to look up PQ private keys.
        """
        if not hasattr(self, "ops") or not self.ops:
            return

        be = get_backend()

        for op in self.ops:
            # op may be either a raw [op_id, op_object] pair (before
            # constructTx wraps them in Op_wrapper) or an Op_wrapper
            # GrapheneObject (after constructTx).
            if isinstance(op, (list, tuple)) and len(op) == 2:
                op_id, op_obj = op[0], op[1]
            else:
                # Op_wrapper: {"op": Operation(graphene_object)}
                operation = op.data.get("op")
                if operation is None:
                    continue
                op_id = operation.id
                op_obj = operation.op  # actual GrapheneObject
            if op_id not in (91, 92, 94):
                continue
            sig_data = op_obj["signature"].data if op_obj["signature"] else b""
            if len(sig_data) > 0:
                continue  # already signed

            # Look up PQ private key from wallet
            pq_private_key = None
            if wallet is not None:
                try:
                    pq_private_key = wallet.get_pq_key(op_obj["from_key"])
                except (KeyError, AttributeError):
                    pass
            if pq_private_key is None:
                raise KeyError(
                    f"no PQ private key for sidechain operation op {op_id}"
                )

            msg = _pack_sidechain_message(op_id, op_obj)
            sig = be.mldsa_sign(pq_private_key, msg)
            if len(sig) != 4627:
                raise ValueError(
                    f"ML-DSA-87 signature must be 4627 bytes, got {len(sig)}"
                )
            op_obj["signature"].data = sig

    # ---- PQ-aware authority discovery (Spec v2.0 Sections 4.14 and 13.1) ----

    def get_potential_signatures_pq(self, authority):
        """Return every key that could satisfy ``authority``.

        Pure local computation over the account authority JSON (no RPC).
        Returns ``{"classical": [...], "pq": [...]}`` of canonical key
        encodings. Mirrors ``bitsharesbase.pq.authority.potential_signatures_pq``.

        :param dict authority: An account authority (owner/active) with
            ``weight_threshold``, ``key_auths`` and optional ``pq_key_auths``.
        :return: ``{"classical": [key_ref, ...], "pq": [key_ref, ...]}``
        """
        return potential_signatures_pq(authority)

    def get_required_signatures_pq(self, authority, available_keys=None):
        """Return the keys still required to satisfy ``authority``.

        With ``available_keys`` (an iterable of public keys the caller holds),
        the result is limited to keys the caller holds that the authority
        references, chosen greedily to reach the threshold. Without it, every
        referenced key is returned. Pure local computation (no RPC).

        :param dict authority: An account authority.
        :param iterable available_keys: Public keys the caller holds
            (base58 strings, ``PublicKeyVariant``, or ``(type, data)`` pairs).
        :return: ``{"classical": [key_ref, ...], "pq": [key_ref, ...]}``
        """
        return required_signatures_pq(authority, available_keys)

    def verify_account_authority(self, account, signatures, permission="active"):
        """Verify that ``signatures`` satisfy ``account[permission]``.

        PQ-aware: ``signatures`` may mix legacy secp256k1 keys and PQ keys
        (ML-DSA-87, SLH-DSA, ...). Keys are matched against ``key_auths`` and
        ``pq_key_auths`` by canonical encoding. Pure local computation (no RPC).

        :param dict account: An account object (as returned by ``get_account``).
        :param iterable signatures: Public keys that signed (base58 strings,
            ``PublicKeyVariant``, or ``(type, data)`` pairs).
        :param str permission: Authority to check (``owner`` or ``active``).
        :return: ``True`` if the signatures reach the weight threshold.
        """
        return _verify_account_authority(account, signatures, permission=permission)

    # ---- PQ signing ---------------------------------------------------------

    def sign_transaction_pq(self, wallet=None, chain_id=None):
        """Sign the transaction with PQ keys for all registered PQ signers.

        Computes the PQ per-key digest per BSIP-147::

            base_digest = SHA-256(pack("BTS-PQ-HYBRID/v1") || pack(chain_id) || pack(tx_digest))
            per_key_digest = SHA-256(pack(base_digest) || pack(key_ref))

        Signs with each required PQ key (ML-DSA-87) and appends
        ``SignatureVariant`` envelopes to ``self.pq_signatures``.

        :param wallet: WalletV2 instance to look up PQ private keys.
                       If not provided, PQ signatures already attached via
                       ``add_pq_signature`` are left as-is.
        :param chain_id: Chain ID hex string (defaults to blockchain chain
                         parameters).
        :return: self
        :raises WalletV2Locked: if the wallet is locked.
        :raises KeyError: if no PQ private key is found for a PQ signer.
        """
        self.constructTx()

        if chain_id is None:
            chain_id_hex = self.blockchain.rpc.chain_params["chain_id"]
            chain_id = bytes.fromhex(chain_id_hex)
        else:
            chain_id = bytes.fromhex(chain_id) if isinstance(chain_id, str) else chain_id

        # Transaction digest (32 bytes)
        tx_digest = self.tx.id()

        # Base PQ-leg digest (same for all PQ signers in this transaction)
        base_digest = _pq_leg_digest(chain_id, tx_digest)

        be = get_backend()

        for pq_signer in self.pq_signers:
            # Look up PQ private key from wallet
            pq_private_key = None
            if wallet is not None:
                try:
                    pq_private_key = wallet.get_pq_key(pq_signer)
                except KeyError:
                    pass
            if pq_private_key is None:
                raise KeyError(
                    "no PQ private key for signer %s" % pq_signer.to_public_key_string()
                )

            # key_ref = key_id = SHA-384(tag || key_data)[:32]
            key_ref = _pq_key_ref(pq_signer)

            # Per-key digest = SHA-256(pack(base_digest) || pack(key_ref))
            per_key_digest = _pq_per_key_digest(base_digest, key_ref)

            # Sign with ML-DSA-87
            sig = be.mldsa_sign(pq_private_key, per_key_digest)

            # Create and attach SignatureVariant envelope
            sig_variant = SignatureVariant(KEY_TYPE_MLDSA_87, key_ref, sig)
            self.add_pq_signature(sig_variant)

        # Sign each PQ sidechain operation (ops 91, 92, 94) with ML-DSA-87
        # over its operation-specific canonical message, binding fee.asset_id
        # in the signature (B-2 remediation).
        self.sign_pq_sidechain_operations(wallet=wallet)

        return self

    def sign_transaction_hybrid(self, wallet=None, chain_id=None):
        """Sign with a tag-3 Hybrid PQ signature for every registered PQ signer.

        Hybrid (BSIP-147 / Spec F.2)::

            classical_sig = secp256k1_compact(tx_digest)                      # 65 bytes
            hybrid_digest = SHA-384(domain || chain_id || tx_digest
                                    || classical_sig || key_ref)              # 48 bytes
            mldsa_sig     = ML-DSA-87(pq_sk, hybrid_digest)                   # 4627 bytes
            envelope      = SignatureVariant(tag=3, key_ref,
                                             classical_sig || mldsa_sig)      # 4692 bytes

        The classical signature is bound into the PQ leg digest, so the PQ leg
        can only verify against the exact classical bytes (cross-leg binding).
        The full 48-byte hybrid leg digest is computed here; the verifier
        truncates it to 32 bytes for the PQ leg check, mirroring core.

        :param wallet: WalletV2 instance to look up classical + PQ private keys.
        :param chain_id: Chain ID hex string (defaults to blockchain chain
                         parameters).
        :return: self
        :raises KeyError: if no classical or PQ private key is found for a
                          PQ signer.
        """
        self.constructTx()

        if chain_id is None:
            chain_id_hex = self.blockchain.rpc.chain_params["chain_id"]
            chain_id = bytes.fromhex(chain_id_hex)
        else:
            chain_id = bytes.fromhex(chain_id) if isinstance(chain_id, str) else chain_id

        # Full transaction digest (bytes). ``tx.id()`` may be a hex string
        # depending on the serializer; normalize to raw bytes.
        tx_digest = self.tx.id()
        if isinstance(tx_digest, str):
            tx_digest = bytes.fromhex(tx_digest)

        be = get_backend()

        for pq_signer in self.pq_signers:
            # Look up classical and PQ private keys from the wallet
            pq_private_key = None
            classical_wif = None
            if wallet is not None:
                try:
                    pq_private_key = wallet.get_pq_key(pq_signer)
                    classical_wif = wallet.get_classical_key(pq_signer)
                except KeyError:
                    pass
            if pq_private_key is None or classical_wif is None:
                raise KeyError(
                    "no classical/PQ private key for signer %s"
                    % pq_signer.to_public_key_string()
                )

            # key_ref = key_id = SHA-384(tag || key_data)[:32]
            key_ref = _pq_key_ref(pq_signer)

            # Classical secp256k1 compact signature (65 bytes) over tx_digest.
            classical_sig = sign_message(tx_digest, classical_wif)

            # Hybrid leg digest binds the classical signature into the PQ digest.
            hybrid_digest = _pq_hybrid_leg_digest(
                chain_id, tx_digest, classical_sig, key_ref
            )

            # ML-DSA-87 signature over the hybrid leg digest (4627 bytes).
            mldsa_sig = be.mldsa_sign(pq_private_key, hybrid_digest)

            # Hybrid envelope: tag 3 || key_ref(32) || classical(65) || PQ(4627)
            sig_variant = SignatureVariant(
                SIG_TYPE_HYBRID, key_ref, classical_sig + mldsa_sig
            )
            self.add_pq_signature(sig_variant)

        # Sign each PQ sidechain operation (ops 91, 92, 94) with ML-DSA-87
        # over its operation-specific canonical message, binding fee.asset_id
        # in the signature (B-2 remediation).
        self.sign_pq_sidechain_operations(wallet=wallet)

        return self



# ---- BTS-KA-1 key-addressed transfer memo helper (RK-3) --------------------

def build_key_transfer_memo(
    memo: str,
    receive_code: bytes | None = None,
    target_address: str | None = None,
    explicit_ek: bytes | None = None,
    backend=None,
) -> dict:
    """Build memo_data fields for a key_transfer operation (BTS-KA-1 RK-3).

    For key-addressed transfers the classical ``from``/``to`` memo fields are
    33 zero bytes each (spec section 5). The PQ memo key comes either from a
    signed receive code (which this helper verifies fail-closed against the
    target address) or from an explicit ML-KEM-1024 encapsulation key.

    The canonical envelope (``pq_ciphertext``, matching bitsharesbase/pq/memo.py
    and lib/ecc/src/pq_memo.js::encodePQMemoRaw byte-for-byte) is:

        version(1) || sender_ek(1568) || kem_ct(1568) || nonce(12) || ct_and_tag

    Args:
        memo: plaintext memo message.
        receive_code: BTS-KA-RECEIVE/v1 signed receive code (8791 bytes).
        target_address: bts1 address the sender is targeting. Required when
            ``receive_code`` is provided.
        explicit_ek: ML-KEM-1024 encapsulation key (1568 bytes).
        backend: optional PQ backend.

    Returns:
        Dict with ``from`` (33 zero bytes), ``to`` (33 zero bytes),
        ``nonce`` (12-byte hex), ``message`` (ct_and_tag hex),
        ``pq_ciphertext`` (full envelope hex).

    Raises:
        ValueError: if options are invalid or receive code verification fails.
    """
    has_code = receive_code is not None
    has_ek = explicit_ek is not None
    if has_code == has_ek:
        raise ValueError(
            "exactly one of receive_code or explicit_ek must be provided"
        )

    if has_code:
        # Sender-side verification, fail closed (spec section 8.3): the code's
        # identity key must hash to the targeted bts1 address and the binding
        # signature must verify before any memo key is used.
        if target_address is None:
            raise ValueError("receive_code requires a target_address")
        result = verify_receive_code(receive_code, target_address, backend=backend)
        if not result["ok"]:
            raise ValueError(f"receive code rejected: {result['reason']}")
        recipient_ek = result["memo_ek"]
    else:
        recipient_ek = explicit_ek
        if not isinstance(recipient_ek, (bytes, bytearray)) or len(recipient_ek) != 1568:
            raise ValueError(
                "explicit_ek must be 1568 bytes (ML-KEM-1024 encapsulation key)"
            )

    # Encode the memo using the recipient's encapsulation key.
    # Key-transfer memos are pure-PQ (no hybrid classical leg) and require
    # PQ_FORMAT_CURRENT so that the PQ memo wire format is emitted.
    with pq_format(PQ_FORMAT_CURRENT):
        envelope = encode_memo(
            recipient_ek=bytes(recipient_ek),
            message=memo.encode("utf8"),
            hybrid=False,
            backend=backend,
        )

    # Slice the canonical flat envelope:
    #   version(1) || sender_ek(1568) || kem_ct(1568) || nonce(12) || ct_and_tag
    OFF_SENDER_EK = 1
    OFF_KEM_CT = OFF_SENDER_EK + 1568  # 1569
    OFF_NONCE = OFF_KEM_CT + 1568  # 3137
    OFF_CT_AND_TAG = OFF_NONCE + 12  # 3149

    nonce = envelope[OFF_NONCE:OFF_CT_AND_TAG]
    ct_and_tag = envelope[OFF_CT_AND_TAG:]

    return {
        "from": b"\x00" * 33,
        "to": b"\x00" * 33,
        "nonce": nonce.hex(),
        "message": ct_and_tag.hex(),
        "pq_ciphertext": envelope.hex(),
    }

    return self
