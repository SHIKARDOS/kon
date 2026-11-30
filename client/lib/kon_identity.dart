import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart';

/// Личность KON — криптографическая пара ключей человека и всё, что из неё
/// выводится: короткий KON-ID для маршрутизации на сервере и ссылка
/// `bikon://connect?key=…` для добавления контакта (QR-код или текст).
///
/// Приватный ключ — 32 байта X25519 (уже «выправленные», как их отдаёт
/// `X25519.newKeyPairFromSeed`). Публичный — 32 байта. Пара живёт на
/// устройстве человека; на сервер уходит только публичный ключ (внутри
/// ссылки), и то лишь тем, кому человек сам её показал.
///
/// KON-ID повторяет справочный Kotlin-код из разговора с Google:
/// первые 32 шестнадцатеричных знака SHA-256 от публичного ключа. По нему
/// сервер кладёт пакет в нужный «почтовый ящик», не зная самого ключа.
class KonIdentity {
  const KonIdentity({
    required this.privateKey,
    required this.publicKey,
    required this.konId,
    required this.link,
  });

  final Uint8List privateKey;
  final Uint8List publicKey;

  /// Короткий идентификатор для маршрутизации: 32 hex-знака.
  final String konId;

  /// Ссылка-приглашение: `bikon://connect?key=<publicKey в base64url>`.
  final String link;

  static const String scheme = 'bikon';
  static const String _linkPrefix = 'bikon://connect?key=';

  /// Свежая пара ключей при первом запуске KON.
  static Future<KonIdentity> generate() async {
    final pair = await X25519().newKeyPair();
    return _fromPair(pair);
  }

  /// Восстановить пару из сохранённого приватного ключа (32 байта).
  static Future<KonIdentity> restore(List<int> privateKey) async {
    final pair = await X25519().newKeyPairFromSeed(privateKey);
    return _fromPair(pair);
  }

  static Future<KonIdentity> _fromPair(SimpleKeyPair pair) async {
    final priv = Uint8List.fromList(await pair.extractPrivateKeyBytes());
    final pub = Uint8List.fromList((await pair.extractPublicKey()).bytes);
    return KonIdentity(
      privateKey: priv,
      publicKey: pub,
      konId: konIdFromPublicKey(pub),
      link: linkFromPublicKey(pub),
    );
  }

  /// KON-ID: первые 32 hex-знака SHA-256 публичного ключа.
  static String konIdFromPublicKey(List<int> publicKey) =>
      crypto.sha256.convert(publicKey).toString().substring(0, 32);

  /// Ссылка-приглашение из публичного ключа.
  static String linkFromPublicKey(List<int> publicKey) =>
      '$_linkPrefix${_b64(publicKey)}';

  /// Публичный ключ в base64url — так он едет в пакете рядом с шифротекстом.
  static String publicKeyToB64(List<int> publicKey) => _b64(publicKey);

  /// Публичный ключ из base64url (как в пакете). Битая строка — `null`.
  static Uint8List? publicKeyFromB64(String b64) {
    try {
      final bytes = _unb64(b64);
      if (bytes.length != 32) return null;
      return Uint8List.fromList(bytes);
    } on FormatException {
      return null;
    }
  }

  /// Ссылка-приглашение с именем: `bikon://connect?key=…&name=Петя`.
  static String linkWithName(List<int> publicKey, String name) {
    final base = linkFromPublicKey(publicKey);
    final imya = name.trim();
    if (imya.isEmpty) return base;
    return '$base&name=${Uri.encodeComponent(imya)}';
  }

  /// Имя из ссылки, если оно там было.
  static String? nameFromLink(String link) {
    final uri = Uri.tryParse(link);
    if (uri == null || uri.scheme != scheme) return null;
    final n = uri.queryParameters['name'];
    if (n == null || n.trim().isEmpty) return null;
    return n.trim();
  }

  /// Публичный ключ из ссылки. Не наша ссылка / битая — `null`.
  static Uint8List? publicKeyFromLink(String link) {
    final uri = Uri.tryParse(link);
    if (uri == null || uri.scheme != scheme) return null;
    final key = uri.queryParameters['key'];
    if (key == null || key.isEmpty) return null;
    try {
      final bytes = _unb64(key);
      if (bytes.length != 32) return null;
      return Uint8List.fromList(bytes);
    } on FormatException {
      return null;
    }
  }
}

/// base64url без `=` — чтобы ссылка и QR-код были короче и без «+ / =».
String _b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

Uint8List _unb64(String s) => base64Url.decode(base64Url.normalize(s));
