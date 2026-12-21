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
    # Core exposes get_global_properties, get_block_header,
    # get_required_signatures_pq, get_potential_signatures_pq,
    # verify_account_authority_pq and get_pq_migration_stats. The status
    # helpers below compute locally from those core RPCs; invented RPC names
    # (get_protection_status, get_scheme_status, get_anchor_status) must never
    # be sent to a node (AR9-017).

    def _core_rpc(self, name, *args, **kwargs):
        """Invoke a core database_api RPC through the dynamic proxy."""
        return Original_Api.__getattr__(self, name)(*args, **kwargs)

    def get_protection_status(self, **kwargs):
        """
        Return the current PQ protection status.

        Computed locally from ``get_global_properties`` chain parameters
        (Spec v2.0 Sections 4.14 and 13.1). Raises the RPC error if chain
        parameters are unavailable; there is no invented node RPC fallback.
        """
        props = self.get_global_properties(**kwargs)
        chain_params = (
            props.get("parameters", {}) if isinstance(props, dict) else {}
        )
        account = kwargs.get("account")
        return compute_protection_status(chain_params, account)

    def get_scheme_status(self, **kwargs):
        """
        Return the status of each configured PQ signature/key scheme.

        Computed locally from ``get_global_properties`` chain parameters
        (Spec v2.0 Sections 4.14 and 13.1). Raises the RPC error if chain
        parameters are unavailable; there is no invented node RPC fallback.
        """
        props = self.get_global_properties(**kwargs)
        chain_params = (
            props.get("parameters", {}) if isinstance(props, dict) else {}
        )
        return compute_scheme_status(chain_params)

    def get_anchor_status(self, **kwargs):
        """
        Return the latest canonical state anchor and its verification status.

        Computed locally from ``get_block_header`` (Spec v2.0 Section M.6).
        Raises if no block header is available; there is no invented node RPC
        fallback.
        """
        block_header = kwargs.get("block_header")
        block_num = kwargs.get("block_num")
        if block_header is None:
            header = self.get_block_header(**kwargs)
            if not isinstance(header, dict):
                raise ValueError("get_block_header returned no block header")
            block_header = header
            block_num = header.get("block_num", block_num)
        return parse_anchor_status(block_header, block_num)

    def get_pq_migration_stats(self, **kwargs):
        """
        Get PQ migration statistics (Gate G2 metric) from the core RPC.
        """
        return self._core_rpc("get_pq_migration_stats", **kwargs)

    def get_required_signatures_pq(self, trx, available_keys, **kwargs):
        """
        Get the subset of available PQ keys that must sign the transaction.

        Delegates to core's get_required_signatures_pq(signed_transaction,
        available_pq_keys) so semantics match the node for the whole
        transaction, not just an account authority (AR9-017).
        """
        return self._core_rpc(
            "get_required_signatures_pq", trx, available_keys, **kwargs
        )

    def get_potential_signatures_pq(self, trx, **kwargs):
        """
        Get every PQ key that could possibly sign the transaction.

        Delegates to core's get_potential_signatures_pq(signed_transaction)
        so semantics match the node (AR9-017).
        """
        return self._core_rpc("get_potential_signatures_pq", trx, **kwargs)

    def verify_account_authority_pq(self, account_name_or_id, signers, **kwargs):
        """
        Verify that PQ public keys have enough authority for an account.

        Computed locally from ``get_account`` + ``verify_account_authority``
        (Spec v2.0 Section 13.1). Falls back to core's
        verify_account_authority_pq RPC if the account cannot be fetched.
        """
        try:
            account = self.get_account(account_name_or_id, **kwargs)
            authority = account.get("active", {}) if isinstance(account, dict) else {}
            if isinstance(signers, (str, bytes)):
                signers = [signers]
            return verify_account_authority(authority, signers)
        except Exception:
            return self._core_rpc(
                "verify_account_authority_pq", account_name_or_id, signers, **kwargs
            )
