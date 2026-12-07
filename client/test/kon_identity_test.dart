import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:kon_protocol/domain/kon_contact.dart';
import 'package:kon_protocol/domain/kon_identity.dart';

/// Страж личности KON: пара ключей, KON-ID, ссылка-приглашение и контакт
/// выводятся и восстанавливаются один в один.
void main() {
  test('generate даёт ключи по 32 байта, KON-ID 32 hex и рабочую ссылку', () async {
    final id = await KonIdentity.generate();
    expect(id.privateKey, hasLength(32));
    expect(id.publicKey, hasLength(32));
    expect(RegExp(r'^[0-9a-f]{32}$').hasMatch(id.konId), isTrue);
    expect(id.link, startsWith('kon://connect?key='));
    // Ссылка несёт тот же публичный ключ.
    expect(KonIdentity.publicKeyFromLink(id.link), id.publicKey);
  });

  test('restore из приватного ключа восстанавливает тот же публичный и ID', () async {
    final id = await KonIdentity.generate();
    final again = await KonIdentity.restore(id.privateKey);
    expect(again.publicKey, id.publicKey);
    expect(again.konId, id.konId);
    expect(again.link, id.link);
  });

  test('konIdFromPublicKey — детерминированный SHA-256, первые 32 hex', () {
    final bytes = Uint8List.fromList(List.generate(32, (i) => i));
    final id = KonIdentity.konIdFromPublicKey(bytes);
    expect(id, KonIdentity.konIdFromPublicKey(bytes));
    expect(id, hasLength(32));
    expect(RegExp(r'^[0-9a-f]+$').hasMatch(id), isTrue);
  });

  test('publicKeyFromLink отсеивает мусор', () {
    expect(KonIdentity.publicKeyFromLink('not a link'), isNull);
    expect(KonIdentity.publicKeyFromLink('https://example.com?key=abc'), isNull);
    expect(KonIdentity.publicKeyFromLink('kon://connect?key=abc'), isNull, reason: 'не 32 байта');
    expect(KonIdentity.publicKeyFromLink('kon://connect'), isNull);
  });

  test('KonContact: из ключа и ссылки — один и тот же ID', () async {
    final id = await KonIdentity.generate();
    final izKlyucha = KonContact.fromPublicKey(id.publicKey, nickname: 'Юрий');
    final izSsylki = KonContact.tryParse(id.link, nickname: 'Юрий');
    expect(izSsylki, isNotNull);
    expect(izSsylki!.konId, izKlyucha.konId);
    expect(izSsylki.konId, id.konId);
    expect(izSsylki.publicKey, id.publicKey);
    expect(izSsylki.nickname, 'Юрий');
    expect(KonContact.tryParse('мусор'), isNull);
  });
}
