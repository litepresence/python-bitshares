# -*- coding: utf-8 -*-
"""PQ registry client cross-interop tests (WP-P2).

Tests JS<->Python interop for the PQ key registry (BSIP-140). Golden vectors
mirror bitshares-js/test/chain/RegistryClient.js and are shared via WP-X3.

Run with::

    PYTHONPATH=. python3 -m pytest tests/test_pq_registry_client.py -v
"""

from __future__ import annotations

import unittest

from bitsharesbase.pq.registry_client import (
    RegistryClient,
    RegistryClientError,
    compute_fingerprint,
    decode_registry_entry,
    encode_registry_custom_op_data,
    encode_registry_entry,
    parse_registry_data,
)
from bitsharesbase.pq.variants import PublicKeyVariant


class TestRegistryClientFingerprint(unittest.TestCase):
    """Fingerprint computation matches JS computeFingerprint."""

    def test_fingerprint_from_base58_string(self):
        key_str = "BTSKEM6jcsrGbz63PB75ZdJf5PxKDBtjygMqgD4hNM7UN3U3fuEpztrfmrBXR91ZFeisMehqsSV8YBwb81h9xN4Fy4ywPGmxqesNP4g41Gb8KUDsvzbJCAveRP2UTFa14G581x8TRTSC5N3hqGGobRJHVAKvR1UdTinwFX9BEuTz1eMmiiYKJUVfDenycA7Pb7sue9zQo7K6JyMiDnwdLjDJV8yY3nrk2DbNZmFfbZMfm19pUeRsSSd1FXkVm4YpTzhzqSBsj7QUzpPzEw5TDiWQ5S8xSUayDCq6FVv7H3MFuMHpoFeoRqWfCpWELAXGv535oV4mbNcotBiiZPFBW4X3dEH3VfSvm7crczqgQxPPuMmkntC6Mqomk2Mri8tRzMLFfT2nfL1i1NfdmZRFkAmYYCyjQYETAUnEi86XC7wV6him67UPajFd4VNwrXca9zZR2ypqcpFscG1Q4TcWxmkuE3MKz7f7XrmkuadgjEgsnjn9P9CXkc88JBnWRYm3vPXrjJnNkdKPGFo5ReFv2EfnJyQpB56zP5m5BWmaytvaaypirDq7kgu2ZZQ4k8vifv3jcxT13VebL5vhRnFwvtCZg5C3JCD3dCGg53SmfKprhXz6kFrSZm7LAYChff8hwPmQQ6zgpiByJ2vcDea3XYNrmD9h4uSSYm94aAE4VLDzMuL6JDN9L9QU22jZe1drCx7dGB5cnS4gjQLc1D1Y3oPhBRjPkvPCuGH4akLR5GWYp1pK44Tt8XUcAFzkNq1aWum7RxdgvQf6uMwW64SiWBHNSTN7FBCHWUEzzsF3FnhVhsynLN9YmVqxhN4NnBhGwKGy7h8d7KdhuKNnkr1CxjetiMgroqN62pCyPdvRC6uVTnBGmDnEgoTb9WDf7C1c93ghDxkDtN5gKzoSJT7yBohxE4o7PZiDUkTtX8myBdkpP4RdaNdi6ctBeBGEspSZkLjGKAxRTFUHgnXH76R8AUSyQ2HNUdDTVK4hiufH8PyRNj8uhChwnn1b4VQDMeWeyC8dfx35j9BvbnKL7EuowERorW4nErW6yPsToGuu4D1aRLGminEaSXgc2EXP7y2zeNUeW3va8zE6Fn634kCDQJkfdEECYUbgJGqMpUBpk9GFhWcQ47GYeN19VFphPi1kZQQtqxJjLbWZHVuVPwNsezSQUuTR3XWrcW91QvyVdoLmUefPiQRpweYJdkqsN15QBvNTDyvDw3nz4CG9Z2mHaqzVjkkv3kg7SbtB2XG9XnUpG9V5Pdwzb5otBbG5bnUHyeVkLvT14Fd9TdR7jhB3owNYNYpbhMJ9vSSRtQ3ZFzbovnoxUziggjXXCeP4B5UNZidCYXFHXrsQ3eBig2kfMWpFYyAQ8Q1E1o296sAPGZARE6wbyhJBpoNJmj9J1u4pU82eY16t9HYHszmxoTQAZxhzoSWVQ4tnrx77FX9LvF7DwvkddtCz5f5V53mGAf5pKaabbsyfs4bCfi7KTopnkud2cH2ymDDWJoH7XhRjNQAGam4an7DQpPnggYfwtr8jMEqrko1LMeo23d88kr2aThQ1rvjhSZzH2ArVGokbUzC1qFGjbLcmG84xruisNxWz9x7nvP71ip7XTsmhp3LCJurjpKisPdW5oyos4AMh7VPHkMSq6WBeKcjhQht7CnjzU7S53YCTF1M9w386CwNTaJ69fgPuii2pL7L3k2mGH7VgLJuygf42f2HW8Fo5ApdG3uNatu2XQyT9q6YG4CffpDmurid2xQsDfnX1UPrAPuhtGFWvQYa4CAtiCBDTuW5Pk3z34E3Y4CKHJf2vmL1e3u4ZDYx75V7QSYKjYbi95W1UfKTjA98vBPgEXjjQfUgU3XVJaPhycYchQZiByTxfkxetr7Js41TxYpDEP6eFSsPha3AcW3n8TSmcAQHutW68xECQKcnBsTbpfufRoARZbs8rUS3vEpYSoNadiDe4qc4KBVJW2zd6EKBX5odxyaPbMBLBz9Pbr3zCXm2BhdTJHEdUUbumWgcF5EAsU4yZVsgZReUSkGeSJjZVJQAtmjGBPPcCzXu7iJa9NMxLPokMaRZuBvCX2KAqoZprV7uvk8cXzejSRV2kSuaBzG7SdwGskTVYFGMuLnyQS4a77daRZBfLCgV9SizEqobS252PQ"
        fp = compute_fingerprint(key_str)
        self.assertEqual(fp, "fb78fa07")
        self.assertEqual(len(fp), 8)

    def test_fingerprint_from_public_key_variant(self):
        key_str = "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"
        pk = PublicKeyVariant.from_public_key_string(key_str)
        fp1 = compute_fingerprint(key_str)
        fp2 = compute_fingerprint(pk)
        self.assertEqual(fp1, fp2)
        self.assertEqual(fp1, "fb78fa07")


class TestRegistryEntryEncodeDecode(unittest.TestCase):
    """Registry entry JSON encode/decode round-trip matches JS SDK."""

    def test_encode_decode_round_trip(self):
        entry = {
            "account": "1.2.123",
            "pq_memo_key": "BTSKEM6jcsrGbz63PB75ZdJf5PxKDBtjygMqgD4hNM7UN3U3fuEpztrfmrBXR91ZFeisMehqsSV8YBwb81h9xN4Fy4ywPGmxqesNP4g41Gb8KUDsvzbJCAveRP2UTFa14G581x8TRTSC5N3hqGGobRJHVAKvR1UdTinwFX9BEuTz1eMmiiYKJUVfDenycA7Pb7sue9zQo7K6JyMiDnwdLjDJV8yY3nrk2DbNZmFfbZMfm19pUeRsSSd1FXkVm4YpTzhzqSBsj7QUzpPzEw5TDiWQ5S8xSUayDCq6FVv7H3MFuMHpoFeoRqWfCpWELAXGv535oV4mbNcotBiiZPFBW4X3dEH3VfSvm7crczqgQxPPuMmkntC6Mqomk2Mri8tRzMLFfT2nfL1i1NfdmZRFkAmYYCyjQYETAUnEi86XC7wV6him67UPajFd4VNwrXca9zZR2ypqcpFscG1Q4TcWxmkuE3MKz7f7XrmkuadgjEgsnjn9P9CXkc88JBnWRYm3vPXrjJnNkdKPGFo5ReFv2EfnJyQpB56zP5m5BWmaytvaaypirDq7kgu2ZZQ4k8vifv3jcxT13VebL5vhRnFwvtCZg5C3JCD3dCGg53SmfKprhXz6kFrSZm7LAYChff8hwPmQQ6zgpiByJ2vcDea3XYNrmD9h4uSSYm94aAE4VLDzMuL6JDN9L9QU22jZe1drCx7dGB5cnS4gjQLc1D1Y3oPhBRjPkvPCuGH4akLR5GWYp1pK44Tt8XUcAFzkNq1aWum7RxdgvQf6uMwW64SiWBHNSTN7FBCHWUEzzsF3FnhVhsynLN9YmVqxhN4NnBhGwKGy7h8d7KdhuKNnkr1CxjetiMgroqN62pCyPdvRC6uVTnBGmDnEgoTb9WDf7C1c93ghDxkDtN5gKzoSJT7yBohxE4o7PZiDUkTtX8myBdkpP4RdaNdi6ctBeBGEspSZkLjGKAxRTFUHgnXH76R8AUSyQ2HNUdDTVK4hiufH8PyRNj8uhChwnn1b4VQDMeWeyC8dfx35j9BvbnKL7EuowERorW4nErW6yPsToGuu4D1aRLGminEaSXgc2EXP7y2zeNUeW3va8zE6Fn634kCDQJkfdEECYUbgJGqMpUBpk9GFhWcQ47GYeN19VFphPi1kZQQtqxJjLbWZHVuVPwNsezSQUuTR3XWrcW91QvyVdoLmUefPiQRpweYJdkqsN15QBvNTDyvDw3nz4CG9Z2mHaqzVjkkv3kg7SbtB2XG9XnUpG9V5Pdwzb5otBbG5bnUHyeVkLvT14Fd9TdR7jhB3owNYNYpbhMJ9vSSRtQ3ZFzbovnoxUziggjXXCeP4B5UNZidCYXFHXrsQ3eBig2kfMWpFYyAQ8Q1E1o296sAPGZARE6wbyhJBpoNJmj9J1u4pU82eY16t9HYHszmxoTQAZxhzoSWVQ4tnrx77FX9LvF7DwvkddtCz5f5V53mGAf5pKaabbsyfs4bCfi7KTopnkud2cH2ymDDWJoH7XhRjNQAGam4an7DQpPnggYfwtr8jMEqrko1LMeo23d88kr2aThQ1rvjhSZzH2ArVGokbUzC1qFGjbLcmG84xruisNxWz9x7nvP71ip7XTsmhp3LCJurjpKisPdW5oyos4AMh7VPHkMSq6WBeKcjhQht7CnjzU7S53YCTF1M9w386CwNTaJ69fgPuii2pL7L3k2mGH7VgLJuygf42f2HW8Fo5ApdG3uNatu2XQyT9q6YG4CffpDmurid2xQsDfnX1UPrAPuhtGFWvQYa4CAtiCBDTuW5Pk3z34E3Y4CKHJf2vmL1e3u4ZDYx75V7QSYKjYbi95W1UfKTjA98vBPgEXjjQfUgU3XVJaPhycYchQZiByTxfkxetr7Js41TxYpDEP6eFSsPha3AcW3n8TSmcAQHutW68xECQKcnBsTbpfufRoARZbs8rUS3vEpYSoNadiDe4qc4KBVJW2zd6EKBX5odxyaPbMBLBz9Pbr3zCXm2BhdTJHEdUUbumWgcF5EAsU4yZVsgZReUSkGeSJjZVJQAtmjGBPPcCzXu7iJa9NMxLPokMaRZuBvCX2KAqoZprV7uvk8cXzejSRV2kSuaBzG7SdwGskTVYFGMuLnyQS4a77daRZBfLCgV9SizEqobS252PQ",
            "fingerprint": "abcd1234",
            "witness_quorum": ["1.2.1", "1.2.2"],
        }
        encoded = encode_registry_entry(entry)
        self.assertIsInstance(encoded, bytes)
        decoded = decode_registry_entry(encoded)
        self.assertEqual(decoded, entry)

    def test_encode_missing_account(self):
        with self.assertRaises(RegistryClientError):
            encode_registry_entry({"pq_memo_key": "BTSKEMabc"})

    def test_encode_missing_key(self):
        with self.assertRaises(RegistryClientError):
            encode_registry_entry({"account": "1.2.123"})

    def test_encode_wrong_prefix(self):
        with self.assertRaises(RegistryClientError):
            encode_registry_entry({"account": "1.2.123", "pq_memo_key": "BTSMLDabc"})

    def test_decode_invalid_json(self):
        with self.assertRaises(RegistryClientError):
            decode_registry_entry(b"not valid json")

    def test_decode_missing_fields(self):
        with self.assertRaises(RegistryClientError):
            decode_registry_entry(b'{"account": "1.2.123"}')

    def test_decode_string_input(self):
        entry = {"account": "1.2.123", "pq_memo_key": "BTSKEMabc"}
        encoded = encode_registry_entry(entry)
        # Also works with string input
        decoded = decode_registry_entry(encoded.decode("utf-8"))
        self.assertEqual(decoded["account"], "1.2.123")


class TestRegistryCustomOpData(unittest.TestCase):
    """Custom operation data encoding matches JS SDK."""

    def test_encode_decode_round_trip(self):
        entry = {
            "account": "1.2.123",
            "pq_memo_key": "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",
            "fingerprint": "abcd1234",
        }
        op_data = encode_registry_custom_op_data("1.2.123", entry, 42)
        self.assertEqual(op_data["id"], 42)
        self.assertEqual(op_data["payer"], "1.2.123")
        self.assertEqual(op_data["required_auths"], ["1.2.123"])
        self.assertEqual(op_data["fee"], {"amount": 0, "asset_id": "1.3.0"})
        self.assertIsInstance(op_data["data"], bytearray)

        parsed = parse_registry_data(op_data["data"])
        self.assertEqual(parsed["account"], "1.2.123")
        self.assertEqual(parsed["pq_memo_key"], entry["pq_memo_key"])
        self.assertEqual(parsed["fingerprint"], "abcd1234")


class TestRegistryClientNoApi(unittest.TestCase):
    """RegistryClient without an API raises appropriately."""

    def test_no_lookup_method(self):
        client = RegistryClient(None)
        self.assertIsNone(client._api)
        self.assertEqual(client._lookup_method, "get_registry_entry")

    def test_no_op_id(self):
        client = RegistryClient(None)
        entry = {
            "account": "1.2.123",
            "pq_memo_key": "BTSKEMabc",
        }
        with self.assertRaises(RegistryClientError):
            client.publish_entry("1.2.123", entry)


if __name__ == "__main__":
    unittest.main()
