import 'dart:convert';

/// Протокол KON между клиентом и ретранслятором (три JSON-типа из разговора
/// с Google). Сервер — «слепой почтовый ящик»: он не знает ключей, видит
/// только `to` (KON-ID получателя) и `payload` (шифротекст base64).
///
/// * `send`   — отдать зашифрованный пакет; `ephemeral:true` для Sync Play
///              (сервер не кладёт в буфер оффлайн-пакетов);
/// * `ack`    — подтверждение доставки: сервер безвозвратно стирает пакет;
/// * `packet` — то, что сервер кладёт получателю (входящее сообщение).
///
/// ПОЧЕМУ В ПАКЕТЕ ЛЕЖИТ ПУБЛИЧНЫЙ КЛЮЧ (`pk`). Раньше KON требовал, чтобы
/// собеседники добавили друг друга ОБА: иначе пакет от незнакомого ключа
/// просто выбрасывался — расшифровать его нечем, а ответ отправить некому.
/// На практике это вышло так: человек добавляет тебя, звонит, а у тебя тишина,
/// и никакой подсказки. С 30.11.2026 отправитель кладёт свой публичный ключ
/// рядом с шифротекстом; получатель проверяет, что KON-ID — это хеш этого
/// ключа, пробует расшифровать и, если получилось, заводит контакт сам.
///
/// Секрета в этом нет: публичный ключ и так ездит в ссылке `kon://connect`,
/// которую человек показывает сам. Расшифровка с чужим ключом невозможна
/// (AES-GCM не сойдётся), поэтому подделать «я — это он» нельзя.
class KonProtocol {
  KonProtocol._();

  static const typeSend = 'send';
  static const typeAck = 'ack';
  static const typePacket = 'packet';

  /// Отправить зашифрованный пакет собеседнику.
  ///
  /// [zvonok] — открытая метка «это вызов»: содержимое остаётся зашифрованным,
  /// но релею видно, что будить получателя надо звонком, а не сообщением
  /// (иначе закрытый телефон молчит, Юрий 01.12.2026).
  /// [otmena] — открытая метка «вызов окончен/отменён»: релею видно, что
  /// закрытому получателю надо послать push ОТМЕНЫ (а не нового звонка),
  /// чтобы нативный рингтон гасился без пробуждения Flutter (Юрий, 04.12.2026).
  static Map<String, Object?> send({
    required String msgId,
    required String to,
    required String payload,
    bool ephemeral = false,
    bool zvonok = false,
    bool otmena = false,
    String? pk,
  }) =>
      {
        'type': typeSend,
        'msg_id': msgId,
        'to': to,
        'payload': payload,
        'ephemeral': ephemeral,
        if (zvonok) 'zvonok': true,
        if (otmena) 'otmena': true,
        if (pk != null && pk.isNotEmpty) 'pk': pk,
      };

  /// Подтвердить доставку — сервер стирает пакет.
  static Map<String, Object?> ack(String msgId) => {
        'type': typeAck,
        'msg_id': msgId,
      };

  /// Разобрать входящее текстовое сообщение WebSocket. Не пакет — `null`.
  static KonPacket? parsePacket(String raw) {
    final data = jsonDecode(raw);
    if (data is! Map<String, dynamic>) return null;
    if (data['type'] != typePacket) return null;
    final msgId = data['msg_id'];
    final from = data['from'];
    final payload = data['payload'];
    if (msgId is! String || from is! String || payload is! String) return null;
    final pk = data['pk'];
    return KonPacket(
      msgId: msgId,
      from: from,
      payload: payload,
      pk: pk is String ? pk : null,
    );
  }

  /// В JSON-строку для отправки в сокет.
  static String encode(Map<String, Object?> message) => jsonEncode(message);
}

/// Входящий зашифрованный пакет от собеседника.
class KonPacket {
  const KonPacket({
    required this.msgId,
    required this.from,
    required this.payload,
    this.pk,
  });

  final String msgId;
  final String from;
  final String payload;

  /// Публичный ключ отправителя (base64url). Может не прийти от старых сборок.
  final String? pk;
}
