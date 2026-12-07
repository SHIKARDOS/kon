import 'dart:typed_data';

import 'kon_identity.dart';

/// Собеседник в KON — контакт «один на один».
///
/// Публичный ключ человек приносит сам (ссылкой `kon://connect?key=…&name=…`
/// или QR-кодом). KON-ID выводится из него — подменить маршрут на сервере
/// нельзя: сервер кладёт пакет по ID, а прочитать шифротекст может только
/// владелец настоящего приватного ключа.
class KonContact {
  const KonContact({
    required this.konId,
    required this.publicKey,
    this.nickname = '',
    this.profileName = '',
    this.avatarPath = '',
    this.pinned = false,
    this.papka = '',
    this.proto = 1,
    this.pqPublicKey,
  });

  /// Постквантовый публичный ключ ML-KEM-768 (1184 байта). Нет — собеседник
  /// на старой сборке, шлём ему только классическую часть.
  final Uint8List? pqPublicKey;

  bool get estPq => pqPublicKey != null && pqPublicKey!.isNotEmpty;

  /// Версия протокола собеседника: 1 — старые сборки (обычные пакеты),
  /// 2 и выше — пакеты выровнены по размеру. Узнаём из его ссылки.
  final int proto;

  /// KON-ID собеседника (маршрут на сервере).
  final String konId;

  /// Публичный ключ X25519 (32 байта).
  final Uint8List publicKey;

  /// Своё имя для этого собеседника (локально, на сервер не уходит).
  final String nickname;

  /// Имя, которым собеседник сам себя назвал (из ссылки или профиля).
  final String profileName;

  /// Локальный путь к его аватарке (если получена).
  final String avatarPath;

  /// Закреплён сверху в списке чатов.
  final bool pinned;

  /// Папка (группа) в списке чатов. Пусто — «Все».
  final String papka;

  /// Как показывать в списке: своё имя > его имя > KON-ID.
  String get imya {
    if (nickname.trim().isNotEmpty) return nickname.trim();
    if (profileName.trim().isNotEmpty) return profileName.trim();
    return konId;
  }

  /// Имя для экрана: если человек не назван, длинный KON-ID не показываем —
  /// пишем «Контакт ABCD» (хвост ключа), чтобы в списке всегда было видно,
  /// кто это (слово Юрия 01.12.2026: «там нужно имя или ник»).
  String get imyaDlyaPokaza {
    final i = imya;
    if (i != konId) return i;
    final hvost = konId.length > 4 ? konId.substring(konId.length - 4) : konId;
    return 'Контакт ${hvost.toUpperCase()}';
  }

  KonContact copyWith({
    String? nickname,
    String? profileName,
    String? avatarPath,
    bool? pinned,
    String? papka,
    int? proto,
    Uint8List? pqPublicKey,
  }) =>
      KonContact(
        konId: konId,
        publicKey: publicKey,
        nickname: nickname ?? this.nickname,
        profileName: profileName ?? this.profileName,
        avatarPath: avatarPath ?? this.avatarPath,
        pinned: pinned ?? this.pinned,
        papka: papka ?? this.papka,
        proto: proto ?? this.proto,
        pqPublicKey: pqPublicKey ?? this.pqPublicKey,
      );

  factory KonContact.fromPublicKey(
    List<int> publicKey, {
    String nickname = '',
    String profileName = '',
    String avatarPath = '',
    int proto = 1,
    Uint8List? pqPublicKey,
  }) =>
      KonContact(
        konId: KonIdentity.konIdFromPublicKey(publicKey),
        publicKey: Uint8List.fromList(publicKey),
        nickname: nickname,
        profileName: profileName,
        avatarPath: avatarPath,
        proto: proto,
        pqPublicKey: pqPublicKey,
      );

  /// Из ссылки-приглашения (имя из ссылки встаёт в профиль). Битый ввод — `null`.
  static KonContact? tryParse(String link, {String nickname = ''}) {
    final key = KonIdentity.publicKeyFromLink(link);
    if (key == null) return null;
    return KonContact.fromPublicKey(
      key,
      nickname: nickname,
      profileName: KonIdentity.nameFromLink(link) ?? '',
      proto: KonIdentity.protoFromLink(link),
      pqPublicKey: KonIdentity.pqFromLink(link),
    );
  }

  String get link => KonIdentity.linkFromPublicKey(publicKey);
}
