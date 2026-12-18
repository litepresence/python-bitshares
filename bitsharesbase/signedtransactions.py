# -*- coding: utf-8 -*-
from graphenebase.signedtransactions import (
    Signed_Transaction as GrapheneSigned_Transaction,
)

from .chains import known_chains
from .operations import Operation
from .objects import PQGatedVector
from .pq.variants import SignatureVariant


class Signed_Transaction(GrapheneSigned_Transaction):
    """
    Create a signed transaction and offer method to create the signature.

    :param num refNum: parameter ref_block_num (see ``getBlockParams``)
    :param num refPrefix: parameter ref_block_prefix (see ``getBlockParams``)
    :param str expiration: expiration date
    :param Array operations:  array of operations
    :param list signatures: list of classical compact signatures
    :param list pq_signatures: list of PQ signature envelopes (current format only)
    """

    known_chains = known_chains
    default_prefix = "BTS"
    operation_klass = Operation

    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            # Collect pq_signatures before parent init (gated field)
            pq_sigs = kwargs.pop("pq_signatures", None)

            super().__init__(*args, **kwargs)

            # Store PQ signatures as a PQ-gated vector
            if pq_sigs is not None:
                self.pq_signatures = PQGatedVector(
                    [SignatureVariant(sig) if not isinstance(sig, SignatureVariant) else sig for sig in pq_sigs]
                )
            else:
                self.pq_signatures = PQGatedVector([])
