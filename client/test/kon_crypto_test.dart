import 'package:test/test.dart';
import 'package:kon_protocol/domain/kon_contact.dart';
import 'package:kon_protocol/domain/kon_crypto.dart';
import 'package:kon_protocol/domain/kon_identity.dart';

/// Страж крипто-ядра KON: X25519 даёт один общий ключ у обоих, AES-256-GCM
/// шифрует и расшифровывает только своим ключом.
void main() {
  test('у обоих собеседников один и тот же ключ сессии', () async {
    final alisa = await KonIdentity.restore(List<int>.filled(32, 1));
    final boris = await KonIdentity.restore(List<int>.filled(32, 2));

    final kAlisy = await KonCrypto.sessionKey(alisa, boris.publicKey);
    final kBorisa = await KonCrypto.sessionKey(boris, alisa.publicKey);

    expect(await kAlisy.extractBytes(), await kBorisa.extractBytes());
  });

  test('шифрование-расшифровка возвращает исходный текст', () async {
    final alisa = await KonIdentity.restore(List<int>.filled(32, 1));
    final boris = await KonIdentity.restore(List<int>.filled(32, 2));
    final kluch = await KonCrypto.sessionKey(alisa, boris.publicKey);

    final tekst = 'Привет из KON! Секрет 123, и музыка — FLAC.';
    final shutro = await KonCrypto.encrypt(tekst, kluch);
    expect(shutro, isNot(contains('Привет')));

    final jasno = await KonCrypto.decrypt(shutro, kluch);
    expect(jasno, tekst);
  });

  test('чужим ключом пакет не открыть', () async {
    final alisa = await KonIdentity.restore(List<int>.filled(32, 1));
    final boris = await KonIdentity.restore(List<int>.filled(32, 2));
    final shpion = await KonIdentity.restore(List<int>.filled(32, 3));

    final kluch = await KonCrypto.sessionKey(alisa, boris.publicKey);
    final chuzhoj = await KonCrypto.sessionKey(alisa, shpion.publicKey);

    final shutro = await KonCrypto.encrypt('тайна', kluch);
    await expectLater(KonCrypto.decrypt(shutro, chuzhoj), throwsA(anything));
  });

  test('битый шифротекст не расшифровывается', () async {
    final alisa = await KonIdentity.restore(List<int>.filled(32, 1));
    final boris = await KonIdentity.restore(List<int>.filled(32, 2));
    final kluch = await KonCrypto.sessionKey(alisa, boris.publicKey);

    final shutro = await KonCrypto.encrypt('тайна', kluch);
    final bajty = List<int>.from(shutro.codeUnits);
    bajty[bajty.length ~/ 2] ^= 0xFF; // портим середину
    final bitoe = String.fromCharCodes(bajty);

    await expectLater(KonCrypto.decrypt(bitoe, kluch), throwsA(anything));
  });

  test('каждый раз новый nonce — одинаковый текст шифруется по-разному', () async {
    final alisa = await KonIdentity.restore(List<int>.filled(32, 1));
    final boris = await KonIdentity.restore(List<int>.filled(32, 2));
    final kluch = await KonCrypto.sessionKey(alisa, boris.publicKey);

    final a = await KonCrypto.encrypt('одинаково', kluch);
    final b = await KonCrypto.encrypt('одинаково', kluch);
    expect(a, isNot(b));
  });

  test('encryptFor/decryptFrom — сквозной путь через контакт', () async {
    final alisa = await KonIdentity.restore(List<int>.filled(32, 1));
    final boris = await KonIdentity.restore(List<int>.filled(32, 2));
    final kontaktBorisa = KonContact.fromPublicKey(boris.publicKey);

    final shutro = await KonCrypto.encryptFor(alisa, kontaktBorisa, 'привет, Борис');
    expect(shutro, isNot(contains('привет')));
    expect(await KonCrypto.decryptFrom(alisa, kontaktBorisa, shutro), 'привет, Борис');
  });
}
