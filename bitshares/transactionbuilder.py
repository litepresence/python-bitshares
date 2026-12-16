# -*- coding: utf-8 -*-
from graphenecommon.transactionbuilder import (
    TransactionBuilder as GrapheneTransactionBuilder,
    ProposalBuilder as GrapheneProposalBuilder,
)

from bitsharesbase import operations
from bitsharesbase.account import PrivateKey, PublicKey
from bitsharesbase.objects import Operation
from bitsharesbase.signedtransactions import Signed_Transaction
from bitsharesbase.operations import Account_migrate_pq
from bitsharesbase.pq.variants import PublicKeyVariant, SignatureVariant
from bitsharesbase.pq.fees import (
    compute_pq_signature_data_fee,
    DEFAULT_PQ_SIGNATURE_DATA_FEE,
)
from bitsharesbase.pq.authority import (
    potential_signatures_pq,
    required_signatures_pq,
    verify_account_authority as _verify_account_authority,
)

from .amount import Amount
from .asset import Asset
from .account import Account
from .instance import BlockchainInstance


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
