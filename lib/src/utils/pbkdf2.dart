import 'dart:typed_data';

import 'package:crypto/crypto.dart';

const _mask32 = 0xffffffff;

/// SHA-256 round constants (FIPS 180-4, section 4.2.2).
const _k = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, //
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

/// SHA-256 initial hash value (FIPS 180-4, section 5.3.3).
const _initialState = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, //
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
];

/// The first 32 bytes of PBKDF2 (RFC 8018) with HMAC-SHA-256, which is the
/// `Hi()` function of SCRAM-SHA-256 (RFC 5802, section 2.2).
///
/// Returns the same bytes as a derivation on top of `Hmac(sha256, password)`,
/// but takes two SHA-256 compressions per iteration instead of four and does
/// not allocate inside the loop:
///
/// * The key is the same for every HMAC, so the states of the hash after the
///   inner and the outer key block are computed once and reused.
/// * From the second iteration on, the message is a 32 byte digest. Together
///   with its padding it fits in one block, and the padding never changes.
Uint8List pbkdf2HmacSha256(List<int> password, List<int> salt, int iterations) {
  // The message schedule. Only the first 16 words are input.
  final w = Uint32List(64);

  // Keys longer than one block are hashed first (RFC 2104, section 2).
  final key = ByteData(64);
  key.buffer.asUint8List().setAll(
      0, password.length > 64 ? sha256.convert(password).bytes : password);

  final initial = Uint32List.fromList(_initialState);
  final inner = Uint32List(8);
  final outer = Uint32List(8);
  for (var i = 0; i < 16; i++) {
    w[i] = key.getUint32(i * 4) ^ 0x36363636;
  }
  _compress(initial, w, inner);
  for (var i = 0; i < 16; i++) {
    w[i] = key.getUint32(i * 4) ^ 0x5c5c5c5c;
  }
  _compress(initial, w, outer);

  // U1 = HMAC(password, salt + INT(1)). This is the only message of variable
  // length: pad it as SHA-256 does, counting the key block in the bit length.
  final messageLength = salt.length + 4;
  final padded = ByteData(((messageLength + 9 + 63) >> 6) << 6);
  padded.buffer.asUint8List()
    ..setAll(0, salt)
    ..[messageLength - 1] = 1
    ..[messageLength] = 0x80;
  // The bit length as two 32 bit words: `setUint64` is not available on the
  // web.
  final bitLength = (64 + messageLength) * 8;
  padded.setUint32(padded.lengthInBytes - 8, bitLength ~/ 0x100000000);
  padded.setUint32(padded.lengthInBytes - 4, bitLength & _mask32);

  final hash = Uint32List(8)..setAll(0, inner);
  for (var offset = 0; offset < padded.lengthInBytes; offset += 64) {
    for (var i = 0; i < 16; i++) {
      w[i] = padded.getUint32(offset + i * 4);
    }
    _compress(hash, w, hash);
  }

  // The message of the outer hash, and of both hashes from now on, is a
  // digest: words 0 to 7 hold the digest and words 8 to 15 the padding for a
  // message of 64 + 32 bytes.
  w.setAll(0, hash);
  w[8] = 0x80000000;
  w.fillRange(9, 15, 0);
  w[15] = (64 + 32) * 8;

  final u = Uint32List(8);
  _compress(outer, w, u);
  final result = Uint32List(8)..setAll(0, u);

  // Ui = HMAC(password, Ui-1)
  for (var n = 1; n < iterations; n++) {
    for (var i = 0; i < 8; i++) {
      w[i] = u[i];
    }
    _compress(inner, w, hash);
    for (var i = 0; i < 8; i++) {
      w[i] = hash[i];
    }
    _compress(outer, w, u);
    for (var i = 0; i < 8; i++) {
      result[i] ^= u[i];
    }
  }

  final bytes = ByteData(32);
  for (var i = 0; i < 8; i++) {
    bytes.setUint32(i * 4, result[i]);
  }
  return bytes.buffer.asUint8List();
}

/// Runs the SHA-256 compression function on the block in `w[0..15]`, starting
/// from the hash value [state], and writes the new hash value to [out].
///
/// [state] and [out] may be the same list. The words 16 to 63 of [w] are
/// overwritten with the message schedule; the first 16 are left as they are.
void _compress(Uint32List state, Uint32List w, Uint32List out) {
  for (var i = 16; i < 64; i++) {
    final w15 = w[i - 15];
    final w2 = w[i - 2];
    final s0 = _rotr(w15, 7) ^ _rotr(w15, 18) ^ (w15 >> 3);
    final s1 = _rotr(w2, 17) ^ _rotr(w2, 19) ^ (w2 >> 10);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & _mask32;
  }

  var a = state[0];
  var b = state[1];
  var c = state[2];
  var d = state[3];
  var e = state[4];
  var f = state[5];
  var g = state[6];
  var h = state[7];

  for (var i = 0; i < 64; i++) {
    final s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25);
    final ch = (e & f) ^ ((~e & _mask32) & g);
    final t1 = (h + s1 + ch + _k[i] + w[i]) & _mask32;
    final s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22);
    final maj = (a & b) ^ (a & c) ^ (b & c);
    final t2 = (s0 + maj) & _mask32;
    h = g;
    g = f;
    f = e;
    e = (d + t1) & _mask32;
    d = c;
    c = b;
    b = a;
    a = (t1 + t2) & _mask32;
  }

  out[0] = (state[0] + a) & _mask32;
  out[1] = (state[1] + b) & _mask32;
  out[2] = (state[2] + c) & _mask32;
  out[3] = (state[3] + d) & _mask32;
  out[4] = (state[4] + e) & _mask32;
  out[5] = (state[5] + f) & _mask32;
  out[6] = (state[6] + g) & _mask32;
  out[7] = (state[7] + h) & _mask32;
}

/// Rotates the 32 bit value [x] right by [n] bits.
int _rotr(int x, int n) => ((x >> n) | (x << (32 - n))) & _mask32;
