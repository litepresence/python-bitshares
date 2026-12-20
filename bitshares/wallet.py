# -*- coding: utf-8 -*-
from bitsharesbase.account import PrivateKey
from bitsharesbase.pq.wallet import WalletV2  # noqa: F401  (PQ wallet v2: Argon2id + AES-256-GCM)
from graphenecommon.wallet import Wallet as GrapheneWallet
from graphenecommon.exceptions import (
    InvalidWifError,
    KeyAlreadyInStoreException,
    KeyNotFound,
    NoWalletException,
    OfflineHasNoRPCException,
    WalletExists,
    WalletLocked,
)
from .instance import BlockchainInstance


@BlockchainInstance.inject
class Wallet(GrapheneWallet):
    def define_classes(self):
        # identical to those in bitshares.py!
        self.default_key_store_app_name = "bitshares"
        self.privatekey_class = PrivateKey

    @classmethod
    def create_v2(cls, passphrase, account=None, tier="light", path=None, backend=None):
        """Create a Wallet v2 (Argon2id + AES-256-GCM) instance.

        Wallet v2 is a standalone PQ key store. SDK users who need PQ memo
        support and Argon2id key derivation should use WalletV2 directly
        until it is fully integrated into the GrapheneWallet API.
        """
        return WalletV2.create(
            passphrase=passphrase,
            account=account,
            tier=tier,
            path=path,
            backend=backend,
        )
