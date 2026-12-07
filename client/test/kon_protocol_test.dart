import 'dart:convert';

import 'package:test/test.dart';
import 'package:kon_protocol/data/kon_protocol.dart';
import 'package:kon_protocol/domain/kon_message.dart';

/// Страж протокола KON: три JSON-типа (send / ack / packet) и свежие id пакетов.
void main() {
  test('send несёт все поля и кодируется в JSON', () {
    final msg = KonProtocol.send(
      msgId: 'abc',
      to: 'id-priyomnika',
      payload: 'ciphertext',
    );
    expect(msg['type'], 'send');
    expect(msg['msg_id'], 'abc');
    expect(msg['to'], 'id-priyomnika');
    expect(msg['payload'], 'ciphertext');
    expect(msg['ephemeral'], false);
    expect(jsonDecode(KonProtocol.encode(msg))['type'], 'send');
  });

  test('ack подтверждает доставку', () {
    final msg = KonProtocol.ack('abc');
    expect(msg['type'], 'ack');
    expect(msg['msg_id'], 'abc');
  });

  test('parsePacket читает входящий пакет и отсеивает чужое', () {
    final paket = KonProtocol.parsePacket(jsonEncode({
      'type': 'packet',
      'msg_id': 'm1',
      'from': 'kto',
      'payload': 'shifr',
    }));
    expect(paket, isNotNull);
    expect(paket!.msgId, 'm1');
    expect(paket.from, 'kto');
    expect(paket.payload, 'shifr');

    expect(KonProtocol.parsePacket(jsonEncode({'type': 'ack', 'msg_id': 'm1'})), isNull);
    expect(KonProtocol.parsePacket(jsonEncode({'type': 'packet', 'msg_id': 1})), isNull);
  });

  test('свежие id пакетов уникальны и шестнадцатеричны', () {
    final a = newKonMsgId();
    final b = newKonMsgId();
    expect(a, isNot(b));
    expect(RegExp(r'^[0-9a-f]{32}$').hasMatch(a), isTrue);
  });
}
