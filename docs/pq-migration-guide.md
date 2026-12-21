# Post-quantum migration guide for python-bitshares

This guide explains how to migrate a BitShares account from secp256k1 keys to
post-quantum keys using python-bitshares 0.8-PQ. It covers PQ key derivation,
PQ memos, the account_migrate_pq operation, wallet v2, and the CLI.

## 1. Why migrate

Every BitShares account stores its owner, active and memo keys in cleartext on
chain as 33-byte compressed secp256k1 points. Unlike P2PKH there is no hash
shield: a quantum computer can recover the private key from the public key and
spend from any account, active or dormant. The migration replaces these keys
with ML-DSA-87 signature keys (2,592 bytes) and ML-KEM-1024 memo/encapsulation
keys (1,568 bytes).

Users keep their existing 16-word brainkey. PQ keys are derived from it, so no
new backup is required.

## 2. PQ key derivation from your brainkey

PQ keys are derived deterministically from the brainkey via HKDF-SHA-384
(BSIP-138, Section 3.3). One ML-DSA-87 key pair and one ML-KEM-1024 key pair
are derived per role (owner, active, memo):

    from bitsharesbase.pq.brainkey import derive_brainkey_pq_keys

    material = derive_brainkey_pq_keys(brainkey_bytes, chain_id, account_index=0)

    owner_mldsa_pk = material["owner"].mldsa_public_key      # 2592 bytes
    memo_mlkem_ek  = material["memo"].mlkem_encapsulation_key # 1568 bytes
    memo_mlkem_dk  = material["memo"].mlkem_decapsulation_key # 64 bytes

The same brainkey, chain_id and account_index always produce the same seeds,
so any wallet that implements BSIP-138 derives identical keys.

## 3. Variant key types and base58 encoding

Keys are versioned variants (BSIP-137, S-1/S-2). The wire format is
`[uint8 tag][raw data]` (exact-size, no length prefix):

| Tag | Type | Raw size | Base58 prefix | Checksum |
|-----|------|----------|---------------|----------|
| 0   | legacy secp256k1 | 33 B | BTS | SHA-256 |
| 0   | ML-DSA-87 | 2592 B | BTSMLD | SHA-384 |
| 1   | ML-DSA-65 | 1952 B | BTSMLD | SHA-384 |
| 4   | SHA-256 commitment | 32 B | BTSMLD | SHA-384 |

ML-KEM encapsulation (memo) keys use the `BTSKEM` prefix with a SHA-384
checksum. Serialize and deserialize variant keys:

    from bitsharesbase.pq.variants import (
        PublicKeyVariant, SignatureVariant,
        KEY_TYPE_MLDSA_87, KEY_TYPE_MLDSA_65,
    )

    # from raw bytes
    pk = PublicKeyVariant((KEY_TYPE_MLDSA_87, mldsa_public_key_bytes))

    # to base58 (BTSMLD prefix, SHA-384 checksum)
    print(pk.to_public_key_string())   # BTSMLD...

    # from base58
    pk2 = PublicKeyVariant.from_public_key_string("BTSMLD...")

    # ML-KEM memo key (BTSKEM prefix)
    kem = PublicKeyVariant.from_kem_public_key(mlkem_ek_bytes)
    print(kem.to_kem_string())         # BTSKEM...

Signatures use `SignatureVariant` with the same wire format (ML-DSA-87
signatures are 4,627 bytes).

## 4. PQ memos

Replace the malleable secp256k1 ECIES memo with ML-KEM-1024 encapsulation plus
AES-256-GCM (BSIP-139). The recipient publishes their ML-KEM encapsulation key
as a BTSKEM address:

    from bitsharesbase.pq.memo import encode_memo_dict, decode_memo_payload

    # encrypt (recipient_ek is raw 1568-byte ML-KEM encapsulation key)
    memo = encode_memo_dict(recipient_ek, message=b"hello PQ memo")

    # decrypt (recipient_dk is the raw 64-byte ML-KEM decapsulation key)
    plaintext = decode_memo_payload(
        payload, recipient_dk, recipient_ek
    )

Before the hard fork, the PQ1 interim format (BSIP-139 Section 5.3) lets new
memos use PQ encryption today: a `PQ1` magic prefix rides inside the existing
memo message field, and recipient PQ memo keys are discovered from the on-chain
registry. Upgraded wallets detect the magic and decrypt; legacy wallets see an
opaque binary memo.

## 5. account_migrate_pq

`account_migrate_pq` atomically replaces an account's owner and active
authorities with PQ variant keys in a single transaction. It is
proposal-compatible (can be submitted as a proposed_op for multisig accounts)
and leaves weights and thresholds unchanged, so mixed classical/PQ authorities
are valid during the transition.

Via the CLI:

    bitshares-cli migrate 1.2.123 \\
        --owner-key BTSMLD... \\
        --active-key BTSMLD... \\
        --owner-threshold 1 --active-threshold 1

Or programmatically:

    from bitshares.transactionbuilder import TransactionBuilder
    from bitsharesbase.pq.variants import PublicKeyVariant

    builder = TransactionBuilder(blockchain_instance=bitshares)
    builder.add_account_migrate_pq_operation("1.2.123", {
        "new_owner_threshold": 1,
        "new_owner_keys": [PublicKeyVariant.from_public_key_string("BTSMLD...")],
        "new_active_threshold": 1,
        "new_active_keys": [PublicKeyVariant.from_public_key_string("BTSMLD...")],
    })

## 6. Wallet v2 (create / upgrade / import)

Wallet v2 (Section 7.2) encrypts keys with AES-256-GCM under an Argon2id
passphrase KDF (>= 64 MiB, t=3, p=1). The file is versioned (version 2).

Create a new wallet:

    from bitsharesbase.pq.wallet import WalletV2

    wallet = WalletV2.create("my passphrase", path="wallet-v2.json")
    wallet.add_key(wif, public_key)
    wallet.save("wallet-v2.json")
    wallet.lock()

Reload and unlock:

    wallet = WalletV2.load("wallet-v2.json")
    wallet.unlock("my passphrase")
    wif = wallet.get_private_key(public_key)
    wallet.lock()

Import from a v1 wallet (the v1 store must be unlocked first):

    wallet = WalletV2.import_v1(v1_store, "v1-passphrase", "v2-passphrase",
                                path="wallet-v2.json")

The v1 store must expose `getPublicKeys()` and
`getPrivateKeyForPublicKey(pub)` returning the decrypted WIF (the
graphenestorage encrypted-key-store interface).

## 7. CLI reference

The `bitshares-cli` entry point (registered in setup.py) exposes three command
groups:

- `bitshares-cli migrate <account> --owner-key <key> --active-key <key>`
  Build an account_migrate_pq operation. Prints the op JSON and wire bytes.
- `bitshares-cli pq-memo encode <BTSKEM-key> <message>`
  Encrypt a memo for a recipient PQ memo key. Prints the memo dict as JSON.
- `bitshares-cli pq-memo decode --payload <hex> --to-dk <hex> --to-ek <hex>`
  Decrypt a memo with the recipient's ML-KEM decapsulation key. Prints the
  plaintext.
- `bitshares-cli registry format <account> <BTSKEM-key> <fingerprint>`
  Format a PQ key registry entry as a custom_operation (BSIP-140). Prints the
  op JSON.

## 8. Interoperability

The serialization in this library is byte-identical to bitshares-core's
`fc::static_variant` representation for `public_key_type` / `signature_type`
(S-1/S-2), and matches bitshares-js. Use the WP-X3 interop matrix fixtures to
verify cross-repo byte compatibility before submitting PQ transactions to
mainnet.
