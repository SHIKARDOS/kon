import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'kon_contact.dart';
import 'kon_identity.dart';

/// Крипто-ядро KON.
///
/// Обмен ключами — настоящий **X25519** (Диффи-Хеллман на эллиптических
/// кривых), а не P-256 ECIES, как по ошибке стояло в справочном Kotlin-коде
/// Google. Шифрование — **AES-256-GCM** (шифр с проверкой целостности).
///
/// Путь каждого сообщения:
/// 1. Два человека обменялись публичными ключами (ссылкой / QR).
/// 2. Каждый у себя считает общий секрет X25519 (секрет по сети не летит).
/// 3. Из общего секрета HKDF-SHA256 выводит 32-байтовый ключ сессии.
/// 4. Текст шифруется AES-256-GCM; сервер видит только шифротекст.
class KonCrypto {
  KonCrypto._();

  static const int version = 1;

  static AesGcm get _cipher => AesGcm.with256bits();

  static Hkdf get _hkdf => Hkdf(hmac: Hmac.sha256(), outputLength: 32);

  static const List<int> _info = [83, 72, 73, 75, 65, 82, 68, 79, 83, 32, 75, 79, 78, 32, 118, 49];

  /// Ключ сессии с собеседником: X25519(мой приватный, его публичный) → HKDF.
  ///
  /// Ключ один и тот же у обоих: `me` и `peerPublicKey` у меня дают то же,
  /// что у собеседника его `me` и мой публичный ключ.
  static Future<SecretKey> sessionKey(KonIdentity me, List<int> peerPublicKey) async {
    final pair = await X25519().newKeyPairFromSeed(me.privateKey);
    final shared = await X25519().sharedSecretKey(
      keyPair: pair,
      remotePublicKey: SimplePublicKey(
        peerPublicKey,
        type: KeyPairType.x25519,
      ),
    );
    return _hkdf.deriveKey(secretKey: shared, info: _info);
  }

  /// Зашифровать текст ключом сессии. Вернёт base64url без `=`.
  ///
  /// Формат пакета: `[1 байт версии][nonce 12][ciphertext][mac 16]`.
  static Future<String> encrypt(String plaintext, SecretKey key) async {
    final box = await _cipher.encrypt(
      utf8.encode(plaintext),
      secretKey: key,
    );
    return _b64(<int>[version, ...box.concatenation()]);
  }

  /// Расшифровать пакет из [encrypt]. Чужой ключ / битый пакет — исключение.
  static Future<String> decrypt(String encoded, SecretKey key) async {
    final raw = _unb64(encoded);
    if (raw.isEmpty || raw.first != version) {
      throw const FormatException('KON: неизвестный формат пакета');
    }
    final box = SecretBox.fromConcatenation(
      raw.sublist(1),
      nonceLength: _cipher.nonceLength,
      macLength: _cipher.macAlgorithm.macLength,
    );
    final clear = await _cipher.decrypt(box, secretKey: key);
    return utf8.decode(clear);
  }

  /// Удобно: зашифровать текст собеседнику, не трогая ключ вручную.
  static Future<String> encryptFor(
    KonIdentity me,
    KonContact peer,
    String plaintext,
  ) async =>
      encrypt(plaintext, await sessionKey(me, peer.publicKey));

  /// Удобно: расшифровать пакет от собеседника.
  static Future<String> decryptFrom(
    KonIdentity me,
    KonContact peer,
    String encoded,
  ) async =>
      decrypt(encoded, await sessionKey(me, peer.publicKey));
}

String _b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

Uint8List _unb64(String s) => base64Url.decode(base64Url.normalize(s));
