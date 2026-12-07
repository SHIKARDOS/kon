import 'dart:convert';

import 'package:test/test.dart';
import 'package:kon_protocol/domain/kon_envelope.dart';

void main() {
  test('blob capability stays inside the encrypted envelope contract', () {
    final encoded = KonEnvelope.blob(
      id: 'a' * 32,
      key: 'file-key',
      name: 'audio.m4a',
      mime: 'audio/mp4',
      size: 42,
      sha: 'digest',
      capability: 'random-capability-token',
    );
    final json = jsonDecode(encoded) as Map<String, dynamic>;
    expect(json['cap'], 'random-capability-token');
    final parsed = KonEnvelope.parse(encoded);
    expect(parsed.kind, 'blob');
    expect(parsed.capability, 'random-capability-token');
  });

  test('legacy blob envelope parses with absent capability as empty', () {
    final parsed = KonEnvelope.parse(jsonEncode({
      'k': 'blob',
      'id': 'b' * 32,
      'key': 'old-key',
      'name': 'legacy.bin',
      'mime': 'application/octet-stream',
      'size': 12,
      'sha': 'old-digest',
    }));
    expect(parsed.kind, 'blob');
    expect(parsed.capability, isEmpty);
  });
}
