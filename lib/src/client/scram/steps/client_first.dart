import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:crypto/crypto.dart';
import 'package:saslprep/saslprep.dart';

import '../../../sasl_scram_exception.dart';
import '../../../utils/parsing.dart';
import '../../../utils/pbkdf2.dart';
import '../../../utils/sasl.dart';
import '../../../utils/typed_data.dart';
import '../../auth.dart';
import '../../sasl_authenticator.dart';
import 'client_last.dart';

class ClientFirst extends SaslStep {
  final String clientFirstMessageBare;
  final UsernamePasswordCredential credential;
  final String rPrefix;
  final Hash hash;

  ClientFirst(super.bytesToSendToServer, this.hash, this.credential,
      this.clientFirstMessageBare, this.rPrefix);

  @override
  SaslStep transition(List<int> bytesReceivedFromServer,
      {passwordDigestResolver? passwordDigestResolver}) {
    final serverFirstMessage = utf8.decode(bytesReceivedFromServer);

    final Map<String, dynamic> decodedMessage =
        parsePayload(serverFirstMessage);

    final r = decodedMessage['r'] as String?;
    if (r == null || !r.startsWith(rPrefix)) {
      throw SaslScramException('Server sent an invalid nonce.');
    }

    final s = decodedMessage['s'];
    final i = int.parse(decodedMessage['i'].toString());

    final encodedHeader = base64.encode(utf8.encode(gs2Header));
    final channelBinding = 'c=$encodedHeader';
    final nonce = 'r=$r';
    final clientFinalMessageWithoutProof = '$channelBinding,$nonce';

    String passwordDigest;
    if (passwordDigestResolver != null) {
      passwordDigest = passwordDigestResolver(credential);
    } else {
      passwordDigest = Saslprep.saslprep(credential.password!);
    }

    final salt = base64.decode(s.toString());

    final saltedPassword = hi(passwordDigest, salt, i, hash);
    final clientKey = computeHMAC(saltedPassword, 'Client Key', hash);
    final storedKey = h(clientKey, hash);
    final authMessage =
        '$clientFirstMessageBare,$serverFirstMessage,$clientFinalMessageWithoutProof';
    final clientSignature = computeHMAC(storedKey, authMessage, hash);
    final clientProof = xor(clientKey, clientSignature);
    final serverKey = computeHMAC(saltedPassword, 'Server Key', hash);
    final serverSignature = computeHMAC(serverKey, authMessage, hash);

    final base64clientProof = base64.encode(clientProof);
    final proof = 'p=$base64clientProof';
    final clientFinalMessage = '$clientFinalMessageWithoutProof,$proof';

    return ClientLast(
        coerceUint8List(utf8.encode(clientFinalMessage)), serverSignature);
  }

  static Uint8List computeHMAC(Uint8List data, String key, Hash hash) {
    final hmac = crypto.Hmac(hash, data);
    return Uint8List.fromList(hmac.convert(utf8.encode(key)).bytes);
  }

  static Uint8List h(Uint8List data, Hash hash) {
    return Uint8List.fromList(hash.convert(data).bytes);
  }

  static Uint8List xor(Uint8List a, Uint8List b) {
    final result = Uint8List(min(a.length, b.length));

    for (var i = 0; i < result.length; i++) {
      result[i] = a[i] ^ b[i];
    }

    return result;
  }

  static Uint8List hi(
      String password, Uint8List salt, int iterations, Hash hash) {
    if (hash == sha256) {
      return pbkdf2HmacSha256(utf8.encode(password), salt, iterations);
    }

    final hmac = crypto.Hmac(hash, utf8.encode(password));

    // salt + INT(1)
    final newSalt = Uint8List(salt.length + 4)
      ..setAll(0, salt)
      ..[salt.length + 3] = 1;

    var u1 = hmac.convert(newSalt).bytes;
    final ui = Uint8List.fromList(u1);

    for (var i = 0; i < iterations - 1; i++) {
      u1 = hmac.convert(u1).bytes;
      for (var j = 0; j < ui.length; j++) {
        ui[j] ^= u1[j];
      }
    }

    return ui;
  }
}
