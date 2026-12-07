import 'dart:convert';

import 'package:test/test.dart';
import 'package:kon_protocol/domain/kon_contact.dart';
import 'package:kon_protocol/domain/kon_identity.dart';
import 'package:kon_protocol/domain/kon_ratchet.dart';

String _encode(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');
List<int> _decode(String encoded) =>
    base64Url.decode(base64Url.normalize(encoded));

/// Портит MAC (последние 16 байт пакета), оставляя версию/nonce/шифротекст.
String _corruptMac(String encoded) {
  final raw = _decode(encoded);
  raw[raw.length - 1] ^= 1;
  return _encode(raw);
}

void main() {
  late KonIdentity alice;
  late KonIdentity bob;
  late KonContact aliceSeesBob;
  late KonContact bobSeesAlice;

  setUp(() async {
    alice = await KonIdentity.restore(List<int>.filled(32, 1));
    bob = await KonIdentity.restore(List<int>.filled(32, 2));
    aliceSeesBob = KonContact.fromPublicKey(bob.publicKey);
    bobSeesAlice = KonContact.fromPublicKey(alice.publicKey);
  });

  test('неверный MAC не сжигает receive-цепочку: валидный пакет после него читается',
      () async {
    final sender = await KonRatchet.start(me: alice, peer: aliceSeesBob);
    final first = await sender.encrypt('привет', pervyj: true);
    final receiver = await KonRatchet.accept(
      me: bob,
      peer: bobSeesAlice,
      ephPub: KonRatchet.ephIz(first)!,
    );
    expect(await receiver.decrypt(first), 'привет');

    final valid = await sender.encrypt('после подделки');
    await expectLater(receiver.decrypt(_corruptMac(valid)), throwsA(anything));
    expect(await receiver.decrypt(valid), 'после подделки');
  });

  test('повторный (уже прочитанный) пакет по-прежнему отвергается', () async {
    final sender = await KonRatchet.start(me: alice, peer: aliceSeesBob);
    final first = await sender.encrypt('раз', pervyj: true);
    final receiver = await KonRatchet.accept(
      me: bob,
      peer: bobSeesAlice,
      ephPub: KonRatchet.ephIz(first)!,
    );
    expect(await receiver.decrypt(first), 'раз');
    await expectLater(receiver.decrypt(first), throwsA(anything));
  });

  test('пропущенный пакет после неверного MAC всё равно догоняется из буфера',
      () async {
    final sender = await KonRatchet.start(me: alice, peer: aliceSeesBob);
    final first = await sender.encrypt('первое', pervyj: true);
    final receiver = await KonRatchet.accept(
      me: bob,
      peer: bobSeesAlice,
      ephPub: KonRatchet.ephIz(first)!,
    );
    expect(await receiver.decrypt(first), 'первое');

    final one = await sender.encrypt('один');
    final two = await sender.encrypt('два');
    final three = await sender.encrypt('три');

    // Портим номер 3, но потом доставляем 1..3 в правильном порядке.
    await expectLater(
        receiver.decrypt(_corruptMac(three)), throwsA(anything));
    expect(await receiver.decrypt(one), 'один');
    expect(await receiver.decrypt(two), 'два');
    expect(await receiver.decrypt(three), 'три');
  });
}
