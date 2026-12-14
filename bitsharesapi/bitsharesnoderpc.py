# -*- coding: utf-8 -*-
import re

from bitsharesbase.chains import known_chains
from bitsharesbase.pq.authority import (
    potential_signatures_pq,
    required_signatures_pq,
    verify_account_authority,
)
from bitsharesbase.pq.status import (
    compute_protection_status,
    compute_scheme_status,
    parse_anchor_status,
    read_pq_parameters,
)
from grapheneapi.api import Api as Original_Api

from . import exceptions


class Api(Original_Api):
    def post_process_exception(self, e):
        msg = exceptions.decodeRPCErrorMsg(e).strip()
        if msg == "missing required active authority":
            raise exceptions.MissingRequiredActiveAuthority
        elif re.match(
            "current_account_itr == acnt_indx.indices().get<by_name>().end()", msg
        ):
            raise exceptions.AccountCouldntBeFoundException(msg)
        elif re.match("Assert Exception: is_valid_name( name )", msg):
            raise exceptions.InvalidAccountNameException(msg)
        elif re.match("^no method with name.*", msg):
            raise exceptions.NoMethodWithName(msg)
        elif msg:
            raise exceptions.UnhandledRPCError(msg)
        else:
            raise e


class BitSharesNodeRPC(Api):
    def get_network(self):
        """
        Identify the connected network.

        This call returns a dictionary with keys chain_id, core_symbol and prefix
        """
        props = self.get_chain_properties()
        chain_id = props["chain_id"]
        for _, v in known_chains.items():
            if v["chain_id"] == chain_id:
                return v
        raise exceptions.UnknownNetworkException(
            "Connecting to unknown network (chain_id: {})!".format(props["chain_id"])
        )

    def get_account(self, name, **kwargs):
        """
        Get full account details from account name or id.

        :param str name: Account name or account id
        """
        if len(name.split(".")) == 3:
            return self.get_objects([name])[0]
        else:
            return self.get_account_by_name(name, **kwargs)

    def get_asset(self, name, **kwargs):
        """
        Get full asset from name of id.

        :param str name: Symbol name or asset id (e.g. 1.3.0)
        """
        if len(name.split(".")) == 3:
            return self.get_objects([name], **kwargs)[0]
        else:
            return self.lookup_asset_symbols([name], **kwargs)[0]

    def get_object(self, o, **kwargs):
        """
        Get object with id ``o``

        :param str o: Full object id
        """
        return self.get_objects([o], **kwargs)[0]

    # ---- PQ-aware node status queries (Spec v2.0 Sections 4.14 and 13.1) ----
    # These are forwarded to the node (core exposes them as RPC methods). The
    # dynamic ``__getattr__`` proxy in the base ``Api`` class would also handle
    # them, but the explicit stubs below give each call a documented entry point
    # and a stable signature for client code.

    def get_protection_status(self, **kwargs):
        """
        Return the current PQ protection status.

        Computed locally from ``get_global_properties`` chain parameters
        (Spec v2.0 Sections 4.14 and 13.1). Falls back to the node RPC if
        chain parameters are unavailable.

        Indicates whether the connected node enforces PQ authorities, whether
        the legacy signature sunset is active, and which PQ schemes are
        enabled/disabled.

        :param kwargs: If ``account`` is provided, uses it as the account
            object for protected-account status; otherwise uses an empty
            account (class-level status only).
        :return: dict with node protection status.
        """
        try:
            props = self.get_global_properties(**kwargs)
            chain_params = (
                props.get("parameters", {}) if isinstance(props, dict) else {}
            )
            account = kwargs.get("account")
            return compute_protection_status(chain_params, account)
        except Exception:
            # Fall back to node RPC if local computation is not possible
            return self.connection.get_protection_status(**kwargs)

    def get_scheme_status(self, **kwargs):
        """
        Return the status of each configured PQ signature/key scheme.

        Computed locally from ``get_global_properties`` chain parameters
        (Spec v2.0 Sections 4.14 and 13.1). Falls back to the node RPC if
        chain parameters are unavailable.

        Core exposes this as the ``get_scheme_status`` RPC method. The result
        lists each scheme (ML-DSA-87, ML-DSA-65, SLH-DSA, SHA-256 commitment)
        with its enabled/disabled state and, where applicable, the authority
        deadline.

        :return: dict keyed by scheme with per-scheme status.
        """
        try:
            props = self.get_global_properties(**kwargs)
            chain_params = (
                props.get("parameters", {}) if isinstance(props, dict) else {}
            )
            return compute_scheme_status(chain_params)
        except Exception:
            # Fall back to node RPC if local computation is not possible
            return self.connection.get_scheme_status(**kwargs)

    def get_anchor_status(self, **kwargs):
        """
        Return the latest canonical state anchor and its verification status.

        Computed locally from ``get_block_header`` (Spec v2.0 Section M.6).
        Falls back to the node RPC if the block header is unavailable.

        Core exposes this as the ``get_anchor_status`` RPC method. The result
        includes the state hash, anchor block number and whether the anchor
        verifies against the node's local state.

        :param kwargs: If ``block_header`` is provided, uses it directly;
            otherwise fetches the current block header from the node.
        :return: dict with the canonical state anchor and verification flag.
        """
        block_header = kwargs.get("block_header")
        block_num = kwargs.get("block_num")
        if block_header is None:
            try:
                header = self.get_block_header(**kwargs)
                if isinstance(header, dict):
                    block_header = header
                    block_num = header.get("block_num", block_num)
            except Exception:
                block_header = None
        if block_header is not None:
            return parse_anchor_status(block_header, block_num)
        # Fall back to node RPC if local computation is not possible
        return self.connection.get_anchor_status(**kwargs)

    def get_pq_migration_stats(self, **kwargs):
        """
        Get PQ migration statistics (Gate G2 metric).

        :return: dict with counts, values, and gate_g2_migrated_value
        """
        return self.connection.get_pq_migration_stats(**kwargs)

    def get_required_signatures_pq(self, trx, available_keys, **kwargs):
        """
        Get the subset of available PQ keys that must sign the transaction.

        Computed locally from the account's active authority using
        ``required_signatures_pq`` (Spec v2.0 Section 13.1). Falls back to the
        node RPC if the account cannot be fetched.

        :param dict trx: Signed transaction to analyze
        :param list available_keys: PQ public keys the client can sign with
        :return: Subset of available_keys that must sign
        """
        try:
            account = self.get_account(trx.get("account", ""), **kwargs)
            authority = account.get("active", {}) if isinstance(account, dict) else {}
            return required_signatures_pq(authority, available_keys)
        except Exception:
            # Fall back to node RPC if local computation is not possible
            return self.connection.get_required_signatures_pq(
                trx, available_keys, **kwargs
            )

    def get_potential_signatures_pq(self, trx, **kwargs):
        """
        Get every PQ key that could possibly sign the transaction.

        Computed locally from the account's active authority using
        ``potential_signatures_pq`` (Spec v2.0 Section 13.1). Falls back to the
        node RPC if the account cannot be fetched.

        :param dict trx: Signed transaction to analyze
        :return: List of PQ public keys that could sign
        """
        try:
            account = self.get_account(trx.get("account", ""), **kwargs)
            authority = account.get("active", {}) if isinstance(account, dict) else {}
            return potential_signatures_pq(authority)
        except Exception:
            # Fall back to node RPC if local computation is not possible
            return self.connection.get_potential_signatures_pq(trx, **kwargs)

    def verify_account_authority_pq(self, account_name_or_id, signers, **kwargs):
        """
        Verify that PQ public keys have enough authority for an account.

        Computed locally from ``get_account`` + ``verify_account_authority``
        (Spec v2.0 Section 13.1). Falls back to the node RPC if the account
        cannot be fetched.

        :param str account_name_or_id: Name or ID of account to check
        :param list signers: PQ public keys to verify
        :return: True if signers have enough authority
        :rtype: bool
        """
        try:
            account = self.get_account(account_name_or_id, **kwargs)
            authority = account.get("active", {}) if isinstance(account, dict) else {}
            if isinstance(signers, (str, bytes)):
                signers = [signers]
            return verify_account_authority(authority, signers)
        except Exception:
            # Fall back to node RPC if local computation is not possible
            return self.connection.verify_account_authority_pq(
                account_name_or_id, signers, **kwargs
            )
