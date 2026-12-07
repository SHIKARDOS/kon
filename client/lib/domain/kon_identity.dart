import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart';
import 'package:pqcrypto/pqcrypto.dart';

/// Личность KON — криптографическая пара ключей человека и всё, что из неё
/// выводится: короткий KON-ID для маршрутизации на сервере и ссылка
/// `kon://connect?key=…` для добавления контакта (QR-код или текст).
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
    this.pqPublicKey,
    this.pqPrivateKey,
  });

  final Uint8List privateKey;
  final Uint8List publicKey;

  /// Постквантовая пара ML-KEM-768 (FIPS 203).
  ///
  /// Публичный ключ едет в ссылке и профиле (1184 байта), приватный лежит
  /// только на устройстве. Нужна, чтобы записанный сегодня трафик нельзя было
  /// расшифровать квантовым компьютером через 10–20 лет.
  final Uint8List? pqPublicKey;
  final Uint8List? pqPrivateKey;

  /// Есть ли постквантовая составляющая у этой личности.
  bool get estPq => pqPublicKey != null && pqPrivateKey != null;

  /// Короткий идентификатор для маршрутизации: 32 hex-знака.
  final String konId;

  /// Ссылка-приглашение: `kon://connect?key=<publicKey в base64url>`.
  final String link;

  static const String scheme = 'kon';
  static const String _linkPrefix = 'kon://connect?key=';

  /// Свежая пара ключей при первом запуске KON.
  static Future<KonIdentity> generate() async {
    final pair = await X25519().newKeyPair();
    final pq = PqcKem.kyber768.generateKeyPair();
    return _fromPair(pair, pqPublic: pq.$1, pqPrivate: pq.$2);
  }

  /// Восстановить пару из сохранённого приватного ключа (32 байта).
  static Future<KonIdentity> restore(
    List<int> privateKey, {
    List<int>? pqPrivate,
    List<int>? pqPublic,
  }) async {
    final pair = await X25519().newKeyPairFromSeed(privateKey);
    // Старая личность без PQ: делаем пару сейчас. Публичный ключ потом
    // разойдётся по ссылке и профилю — собеседник получит его при обмене.
    if (pqPrivate == null || pqPublic == null) {
      final pq = PqcKem.kyber768.generateKeyPair();
      return _fromPair(pair, pqPublic: pq.$1, pqPrivate: pq.$2);
    }
    return _fromPair(pair, pqPublic: pqPublic, pqPrivate: pqPrivate);
  }

  static Future<KonIdentity> _fromPair(
    SimpleKeyPair pair, {
    List<int>? pqPublic,
    List<int>? pqPrivate,
  }) async {
    final priv = Uint8List.fromList(await pair.extractPrivateKeyBytes());
    final pub = Uint8List.fromList((await pair.extractPublicKey()).bytes);
    return KonIdentity(
      privateKey: priv,
      publicKey: pub,
      konId: konIdFromPublicKey(pub),
      link: linkFromPublicKey(pub),
      pqPublicKey: pqPublic == null ? null : Uint8List.fromList(pqPublic),
      pqPrivateKey: pqPrivate == null ? null : Uint8List.fromList(pqPrivate),
    );
  }

  /// KON-ID: первые 32 hex-знака SHA-256 публичного ключа.
  static String konIdFromPublicKey(List<int> publicKey) =>
      crypto.sha256.convert(publicKey).toString().substring(0, 32);

  /// Версия протокола, которую несёт наша ссылка.
  ///
  /// 2 — пакеты выровнены по размеру (релей не видит, короткое сообщение или
  /// длинное). Старые сборки лишний параметр просто игнорируют и работают
  /// по-прежнему, поэтому переход никого не ломает.
  static const int protocolVersion = 3;

  /// Ссылка-приглашение из публичного ключа — БЕЗ версии.
  ///
  /// Это каноническая ссылка: она же хранится у собеседника как адрес и
  /// НЕ должна обещать формат, которого он не знает.
  static String linkFromPublicKey(List<int> publicKey) =>
      '$_linkPrefix${_b64(publicKey)}';

  /// Ссылка для показа человеку (QR, «поделиться»).
  ///
  /// `&v=2` — «я умею выровненные пакеты». Старые сборки лишний параметр
  /// игнорируют, поэтому переход никого не ломает.
  static String linkForShare(List<int> publicKey, {List<int>? pqPublicKey}) {
    final base = '${linkFromPublicKey(publicKey)}&v=$protocolVersion';
    if (pqPublicKey == null || pqPublicKey.isEmpty) return base;
    // Постквантовый ключ (1184 байта) делает ссылку длинной, но иначе
    // собеседник не сможет прислать нам квантовый секрет.
    return '$base&pq=${_b64(pqPublicKey)}';
  }

  /// Постквантовый публичный ключ из ссылки. Нет — `null` (старая сборка).
  static Uint8List? pqFromLink(String link) {
    final uri = Uri.tryParse(link);
    if (uri == null || uri.scheme != scheme) return null;
    final pq = uri.queryParameters['pq'];
    if (pq == null || pq.isEmpty) return null;
    try {
      final bytes = _unb64(pq);
      return bytes.isEmpty ? null : Uint8List.fromList(bytes);
    } on FormatException {
      return null;
    }
  }

  /// Версия протокола из ссылки. Нет параметра — 1 (старая сборка).
  static int protoFromLink(String link) {
    final uri = Uri.tryParse(link);
    if (uri == null || uri.scheme != scheme) return 1;
    final v = int.tryParse(uri.queryParameters['v'] ?? '') ?? 1;
    return v >= 1 && v <= 9 ? v : 1;
  }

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

  /// Ссылка-приглашение с именем: `kon://connect?key=…&name=Петя`.
  static String linkWithName(
    List<int> publicKey,
    String name, {
    List<int>? pqPublicKey,
  }) {
    // Это приглашение, которое человек показывает другим, — значит, несёт
    // нашу версию протокола и постквантовый ключ.
    final base = linkForShare(publicKey, pqPublicKey: pqPublicKey);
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
