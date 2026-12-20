// SPDX-License-Identifier: Apache-2.0
// holo-ed25519: Ed25519 signatures with a C ABI.
//
// ADR-0012 implementation route B: the component library keeps a C ABI, but
// this translation unit is Zig and exports C functions. The C side never sees
// Zig types or allocators.
//
// Keys are raw bytes, never strings:
//   secret key 32 bytes (RFC 8032 seed), public key 32 bytes, signature 64.

const std = @import("std");
const Ed25519 = std.crypto.sign.Ed25519;

pub const PUBLIC_KEY_BYTES = 32;
pub const SECRET_KEY_BYTES = 32;
pub const SIGNATURE_BYTES = 64;

pub fn verify(public_key: [PUBLIC_KEY_BYTES]u8, message: []const u8, signature: [SIGNATURE_BYTES]u8) !void {
    const pk = try Ed25519.PublicKey.fromBytes(public_key);
    const sig = Ed25519.Signature.fromBytes(signature);
    try sig.verify(message, pk);
}

pub fn sign(secret_key: [SECRET_KEY_BYTES]u8, message: []const u8) ![SIGNATURE_BYTES]u8 {
    const pair = try Ed25519.KeyPair.generateDeterministic(secret_key);
    const sig = try pair.sign(message, null);
    return sig.toBytes();
}

pub fn publicKey(secret_key: [SECRET_KEY_BYTES]u8) ![PUBLIC_KEY_BYTES]u8 {
    const pair = try Ed25519.KeyPair.generateDeterministic(secret_key);
    return pair.public_key.toBytes();
}

fn messageSlice(message: ?[*]const u8, message_len: usize) ?[]const u8 {
    if (message_len == 0) {
        return &.{};
    }
    const pointer = message orelse return null;
    return pointer[0..message_len];
}

export fn holo_ed25519_verify(
    public_key: ?[*]const u8,
    message: ?[*]const u8,
    message_len: usize,
    signature: ?[*]const u8,
) callconv(.c) c_int {
    const key_bytes = public_key orelse return -1;
    const sig_bytes = signature orelse return -1;
    const msg = messageSlice(message, message_len) orelse return -1;
    verify(key_bytes[0..PUBLIC_KEY_BYTES].*, msg, sig_bytes[0..SIGNATURE_BYTES].*) catch return -1;
    return 0;
}

export fn holo_ed25519_sign(
    secret_key: ?[*]const u8,
    message: ?[*]const u8,
    message_len: usize,
    out_signature: ?[*]u8,
) callconv(.c) c_int {
    const key_bytes = secret_key orelse return -1;
    const out = out_signature orelse return -1;
    const msg = messageSlice(message, message_len) orelse return -1;
    const signature = sign(key_bytes[0..SECRET_KEY_BYTES].*, msg) catch return -1;
    @memcpy(out[0..SIGNATURE_BYTES], &signature);
    return 0;
}

export fn holo_ed25519_public_key(
    secret_key: ?[*]const u8,
    out_public: ?[*]u8,
) callconv(.c) c_int {
    const key_bytes = secret_key orelse return -1;
    const out = out_public orelse return -1;
    const public_key = publicKey(key_bytes[0..SECRET_KEY_BYTES].*) catch return -1;
    @memcpy(out[0..PUBLIC_KEY_BYTES], &public_key);
    return 0;
}

fn hexToArray(comptime hex: []const u8) [hex.len / 2]u8 {
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

test "RFC 8032 TEST 1: empty message" {
    const seed = hexToArray("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    const pk_expected = hexToArray("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    const sig_expected = hexToArray(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" ++
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    try std.testing.expectEqualSlices(u8, &pk_expected, &try publicKey(seed));
    try std.testing.expectEqualSlices(u8, &sig_expected, &try sign(seed, ""));
    try verify(pk_expected, "", sig_expected);
}

test "RFC 8032 TEST 2: one byte" {
    const seed = hexToArray("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    const pk_expected = hexToArray("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    const sig_expected = hexToArray(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" ++
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );
    try std.testing.expectEqualSlices(u8, &sig_expected, &try sign(seed, &.{0x72}));
    try verify(pk_expected, &.{0x72}, sig_expected);
    try std.testing.expectError(error.SignatureVerificationFailed, verify(pk_expected, &.{0x73}, sig_expected));
}

test "RFC 8032 TEST 3: two bytes" {
    const seed = hexToArray("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
    const pk_expected = hexToArray("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    const sig_expected = hexToArray(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" ++
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    );
    try std.testing.expectEqualSlices(u8, &sig_expected, &try sign(seed, &.{ 0xaf, 0x82 }));
    try verify(pk_expected, &.{ 0xaf, 0x82 }, sig_expected);
}