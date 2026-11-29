// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Domain constants of PROTOCOL_POOL.md Section 2.1:
// DOMAIN_X = BigEndian(SHA256(ascii_tag)) mod R_BN254.
// Values are the frozen big-endian hex encodings; test/vectors.test.mjs checks
// them against the SHA-256 derivation and spec/vectors/v3_test_vectors.json.
pragma circom 2.2.3;

// SHA256("parnote-pk-v3") mod r (252-bit)
function DOMAIN_PK() {
    return 0x0a26de9b0583d82a014c735ac7749ad55efd13175617104535a1d8864aa07b6d;
}

// SHA256("parnote-cm-v3") mod r (253-bit)
function DOMAIN_CM() {
    return 0x197494764bb6f3160153a280eab1a7c17a3cf5f06e0b9a735bf161144fc3a4bf;
}

// SHA256("parnote-real-nf-v3") mod r (252-bit)
function DOMAIN_REAL_NF() {
    return 0x0caf0f897f6c46be77eb478c21a99eb44f7a91e8fe922f57bd2e56cb19c63b0d;
}

// SHA256("parnote-dummy-nf-v3") mod r (253-bit)
function DOMAIN_DUMMY_NF() {
    return 0x115667e0bcf0d5ece134783825d31c2778e99be37bf8aa19366f0caf8f0ca047;
}
