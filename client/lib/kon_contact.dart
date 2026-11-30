import 'dart:typed_data';

import 'kon_identity.dart';

/// Собеседник в KON — контакт «один на один».
///
/// Публичный ключ человек приносит сам (ссылкой `bikon://connect?key=…&name=…`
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
  });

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

  KonContact copyWith({
    String? nickname,
    String? profileName,
    String? avatarPath,
    bool? pinned,
    String? papka,
  }) =>
      KonContact(
        konId: konId,
        publicKey: publicKey,
        nickname: nickname ?? this.nickname,
        profileName: profileName ?? this.profileName,
        avatarPath: avatarPath ?? this.avatarPath,
        pinned: pinned ?? this.pinned,
        papka: papka ?? this.papka,
      );

  factory KonContact.fromPublicKey(
    List<int> publicKey, {
    String nickname = '',
    String profileName = '',
    String avatarPath = '',
  }) =>
      KonContact(
        konId: KonIdentity.konIdFromPublicKey(publicKey),
        publicKey: Uint8List.fromList(publicKey),
        nickname: nickname,
        profileName: profileName,
        avatarPath: avatarPath,
      );

  /// Из ссылки-приглашения (имя из ссылки встаёт в профиль). Битый ввод — `null`.
  static KonContact? tryParse(String link, {String nickname = ''}) {
    final key = KonIdentity.publicKeyFromLink(link);
    if (key == null) return null;
    return KonContact.fromPublicKey(
      key,
      nickname: nickname,
      profileName: KonIdentity.nameFromLink(link) ?? '',
    );
  }

  String get link => KonIdentity.linkFromPublicKey(publicKey);
}
