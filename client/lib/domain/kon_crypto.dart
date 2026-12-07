import 'dart:convert';
import 'dart:math';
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

  /// Версия 2: пакет выровнен по размеру.
  static const int versionPad = 2;

  /// Граница выравнивания. Всё, что короче, едет одним размером — релей не
  /// может отличить «Ок» от абзаца ни по длине, ни по числу пакетов.
  static const int _blok = 512;

  /// Зашифровать текст ключом сессии. Вернёт base64url без `=`.
  ///
  /// Формат пакета: `[1 байт версии][nonce 12][ciphertext][mac 16]`.
  ///
  /// [proto] — версия протокола собеседника. 1 — как раньше (длина видна),
  /// 2 — с выравниванием: перед шифрованием кладём `[длина 2 байта][текст]
  /// [случайный шум]` до границы блока. Шум внутри шифротекста, поэтому
  /// снаружи не видно ни длины, ни конца текста.
  static Future<String> encrypt(
    String plaintext,
    SecretKey key, {
    int proto = 1,
  }) async {
    final data = utf8.encode(plaintext);
    final int ver;
    final List<int> body;
    if (proto >= versionPad) {
      ver = versionPad;
      body = _vyrovnyat(data);
    } else {
      ver = version;
      body = data;
    }
    final box = await _cipher.encrypt(body, secretKey: key);
    return _b64(<int>[ver, ...box.concatenation()]);
  }

  /// Текст → блок фиксированного размера: `[длина][текст][шум]`.
  static List<int> _vyrovnyat(List<int> data) {
    if (data.length > 0xFFFF) {
      // Такой длинный текст в одно сообщение не поедет — оставляем как есть.
      return data;
    }
    final nuzhno = 2 + data.length;
    var blok = _blok;
    while (blok < nuzhno) {
      blok += _blok;
    }
    final out = Uint8List(blok);
    out[0] = (data.length >> 8) & 0xFF;
    out[1] = data.length & 0xFF;
    out.setRange(2, 2 + data.length, data);
    // Хвост — настоящий случайный шум, а не нули: нули сами по себе
    // выдают, где кончился текст.
    final rnd = Random.secure();
    for (var i = nuzhno; i < blok; i++) {
      out[i] = rnd.nextInt(256);
    }
    return out;
  }

  /// Каким протоколом пришёл пакет. Нужно, чтобы ответ незнакомцу пошёл
  /// в его формате: иначе старый клиент не прочитает выровненный пакет.
  static int verzeOf(String encoded) {
    try {
      final raw = _unb64(encoded);
      return raw.isEmpty ? version : raw.first;
    } on FormatException {
      return version;
    }
  }

  /// Расшифровать пакет из [encrypt]. Чужой ключ / битый пакет — исключение.
  static Future<String> decrypt(String encoded, SecretKey key) async {
    final raw = _unb64(encoded);
    if (raw.isEmpty) {
      throw const FormatException('KON: пустой пакет');
    }
    final ver = raw.first;
    if (ver != version && ver != versionPad) {
      throw const FormatException('KON: неизвестный формат пакета');
    }
    final box = SecretBox.fromConcatenation(
      raw.sublist(1),
      nonceLength: _cipher.nonceLength,
      macLength: _cipher.macAlgorithm.macLength,
    );
    final clear = await _cipher.decrypt(box, secretKey: key);
    if (ver == versionPad) {
      if (clear.length < 2) {
        throw const FormatException('KON: пакет короче заголовка');
      }
      final dlina = (clear[0] << 8) | clear[1];
      if (2 + dlina > clear.length) {
        throw const FormatException('KON: длина больше пакета');
      }
      return utf8.decode(clear.sublist(2, 2 + dlina));
    }
    return utf8.decode(clear);
  }

  /// Удобно: зашифровать текст собеседнику, не трогая ключ вручную.
  static Future<String> encryptFor(
    KonIdentity me,
    KonContact peer,
    String plaintext,
  ) async =>
      encrypt(
        plaintext,
        await sessionKey(me, peer.publicKey),
        // Что умеет собеседник — знаем из его ссылки. Старым шлём как раньше.
        proto: peer.proto,
      );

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
