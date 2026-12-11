import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:sasl_scram/sasl_scram.dart';
import 'package:sasl_scram/src/client/scram/steps/client_completed.dart';
import 'package:sasl_scram/src/client/scram/steps/client_first.dart';
import 'package:sasl_scram/src/utils/pbkdf2.dart';
import 'package:test/test.dart';

String hex(List<int> bytes) =>
    bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();

Uint8List bytes(int length, {int seed = 0}) => Uint8List.fromList(
    List.generate(length, (i) => (i * 131 + seed * 31 + 7) & 0xff));

/// Hi() written directly after its definition in RFC 5802, section 2.2, with
/// a new HMAC for every iteration. Used as the reference for [ClientFirst.hi].
Uint8List referenceHi(
    String password, Uint8List salt, int iterations, Hash hash) {
  List<int> hmac(List<int> message) =>
      Hmac(hash, utf8.encode(password)).convert(message).bytes;

  var u = hmac([...salt, 0, 0, 0, 1]);
  final result = List<int>.of(u);
  for (var i = 1; i < iterations; i++) {
    u = hmac(u);
    for (var j = 0; j < result.length; j++) {
      result[j] ^= u[j];
    }
  }
  return Uint8List.fromList(result);
}

class _FixedStringGenerator extends RandomStringGenerator {
  final String value;

  _FixedStringGenerator(this.value);

  @override
  String generate(int length) => value;
}

void main() {
  final hashes = {'sha1': sha1, 'sha256': sha256, 'sha512': sha512};

  group('hi', () {
    // PBKDF2 with one block of output is the same function as Hi().
    test('RFC 6070 PBKDF2-HMAC-SHA1 test vectors', () {
      final salt = Uint8List.fromList(utf8.encode('salt'));

      expect(hex(ClientFirst.hi('password', salt, 1, sha1)),
          '0c60c80f961f0e71f3a9b524af6012062fe037a6');
      expect(hex(ClientFirst.hi('password', salt, 2, sha1)),
          'ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957');
      expect(hex(ClientFirst.hi('password', salt, 4096, sha1)),
          '4b007901b765489abead49d926f721d065a429c1');
    });

    test('PBKDF2-HMAC-SHA256 test vectors', () {
      final salt = Uint8List.fromList(utf8.encode('salt'));

      expect(
          hex(ClientFirst.hi('password', salt, 1, sha256)),
          '120fb6cffcf8b32c43e7225256c4f837'
          'a86548c92ccc35480805987cb70be17b');
      expect(
          hex(ClientFirst.hi('password', salt, 2, sha256)),
          'ae4d0c95af6b46d32d0adff928f06dd0'
          '2a303f8ef3c251dfd6e2d85a95474c43');
      expect(
          hex(ClientFirst.hi('password', salt, 4096, sha256)),
          'c5e478d59288c841aa530db6845c4c8d'
          '962893a001ce4e11a4963873aa98134a');
      expect(
          hex(ClientFirst.hi(
              'passwordPASSWORDpassword',
              Uint8List.fromList(
                  utf8.encode('saltSALTsaltSALTsaltSALTsaltSALTsalt')),
              4096,
              sha256)),
          '348c89dbcbd32b2f32d814b8116e84cf'
          '2b17347ebc1800181c4e2a1fb8dd53e1');
      expect(
          hex(ClientFirst.hi('pass\u0000word',
              Uint8List.fromList(utf8.encode('sa\u0000lt')), 4096, sha256)),
          startsWith('89b69d0516f829893c696226650a8687'));
    });

    for (final entry in hashes.entries) {
      final name = entry.key;
      final hash = entry.value;

      void check(String password, Uint8List salt, int iterations) {
        expect(ClientFirst.hi(password, salt, iterations, hash),
            referenceHi(password, salt, iterations, hash),
            reason: 'password of ${utf8.encode(password).length} bytes, '
                'salt of ${salt.length} bytes, $iterations iterations');
      }

      test('$name: iteration counts', () {
        for (final iterations in [1, 2, 3, 100, 4096, 10000]) {
          check('pencil', bytes(16), iterations);
        }
      });

      test('$name: an iteration count below 1 is handled as 1', () {
        check('pencil', bytes(16), 0);
        check('pencil', bytes(16), -1);
      });

      test('$name: password lengths', () {
        // Keys longer than the block size of the hash (64 bytes for SHA-1 and
        // SHA-256, 128 bytes for SHA-512) are hashed first.
        for (final length in [
          0,
          1,
          20,
          32,
          55,
          56,
          63,
          64,
          65,
          100,
          127,
          128
        ]) {
          check('a' * length, bytes(16, seed: length), 3);
        }
        check('p' * 129, bytes(16), 3);
        check('p' * 1000, bytes(16), 3);
      });

      test('$name: non-ASCII passwords', () {
        check('übelkübel', bytes(28), 5);
        check('пароль', bytes(16), 5);
        check('密码\u{1F600}', bytes(16), 5);
        check('ü' * 40, bytes(16), 5);
      });

      test('$name: salt lengths', () {
        // The lengths around 51 to 60 and 115 to 124 are the ones where the
        // padding of the first message moves to another block.
        final lengths = [
          0, 1, 4, 16, 28, 32, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, //
          61, 63, 64, 65, 100, 115, 116, 119, 120, 123, 124, 128, 200, 1000
        ];
        for (final length in lengths) {
          check('pencil', bytes(length), 3);
          check('', bytes(length), 2);
        }
      });

      test('$name: does not modify the salt', () {
        final salt = bytes(16);
        ClientFirst.hi('pencil', salt, 10, hash);
        expect(salt, bytes(16));
      });
    }
  });

  group('pbkdf2HmacSha256', () {
    test('test vector', () {
      expect(
          hex(pbkdf2HmacSha256(
              utf8.encode('password'), utf8.encode('salt'), 2)),
          'ae4d0c95af6b46d32d0adff928f06dd0'
          '2a303f8ef3c251dfd6e2d85a95474c43');
    });

    test('accepts any list of bytes and does not modify it', () {
      final password = List<int>.of(utf8.encode('pencil'));
      final salt = List<int>.of(bytes(16));

      expect(pbkdf2HmacSha256(password, salt, 100),
          referenceHi('pencil', bytes(16), 100, sha256));
      expect(password, utf8.encode('pencil'));
      expect(salt, bytes(16));
    });
  });

  group('xor', () {
    test('uses the length of the shorter list', () {
      final a = Uint8List.fromList([0xff, 0x0f, 0xaa]);
      final b = Uint8List.fromList([0x0f, 0x0f]);

      expect(ClientFirst.xor(a, b), [0xf0, 0x00]);
      expect(ClientFirst.xor(b, a), [0xf0, 0x00]);
      expect(ClientFirst.xor(a, a), [0, 0, 0]);
      expect(ClientFirst.xor(a, Uint8List(0)), isEmpty);
      expect(a, [0xff, 0x0f, 0xaa]);
      expect(b, [0x0f, 0x0f]);
    });
  });

  group('RFC examples', () {
    void checkExchange(
        {required String mechanism,
        required Hash hash,
        required String clientNonce,
        required String serverFirst,
        required String clientFinal,
        required String serverFinal}) {
      final first = ScramMechanism(
              mechanism,
              hash,
              UsernamePasswordCredential(username: 'user', password: 'pencil'),
              _FixedStringGenerator(clientNonce))
          .initialize(specifyUsername: true);
      expect(
          utf8.decode(first.bytesToSendToServer), 'n,,n=user,r=$clientNonce');

      final last = first.transition(utf8.encode(serverFirst));
      expect(utf8.decode(last.bytesToSendToServer), clientFinal);

      final completed = last.transition(utf8.encode(serverFinal));
      expect(completed, isA<ClientCompleted>());
    }

    test('RFC 5802 SCRAM-SHA-1 exchange', () {
      checkExchange(
          mechanism: 'SCRAM-SHA-1',
          hash: sha1,
          clientNonce: 'fyko+d2lbbFgONRv9qkxdawL',
          serverFirst: 'r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,'
              's=QSXCR+Q6sek8bf92,i=4096',
          clientFinal: 'c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,'
              'p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts=',
          serverFinal: 'v=rmF9pqV8S7suAoZWja4dJRkFsKQ=');
    });

    test('RFC 7677 SCRAM-SHA-256 exchange', () {
      checkExchange(
          mechanism: 'SCRAM-SHA-256',
          hash: sha256,
          clientNonce: 'rOprNGfwEbeRWgbNEkqO',
          serverFirst: 'r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF\$k0,'
              's=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096',
          clientFinal:
              'c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF\$k0,'
              'p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=',
          serverFinal: 'v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=');
    });
  });
}
