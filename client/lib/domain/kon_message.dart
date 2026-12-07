import 'dart:math';

/// Сообщение KON — то, что хранится локально и летает по сети.
///
/// Текстовое сообщение хранит только [ciphertext] — открытого текста в модели
/// нет. Вложение (фото/файл/аудио/видео) хранит локальный путь к файлу
/// [attachmentPath]; сам файл на сервер не уходит, а передаётся кусками и
/// собирается у собеседника.
class KonMessage {
  const KonMessage({
    required this.msgId,
    required this.peerKonId,
    required this.fromMe,
    required this.sentAt,
    required this.ciphertext,
    this.attachmentPath = '',
    this.attachmentName = '',
    this.attachmentMime = '',
    this.attachmentSize = 0,
    this.deliveryPending = false,
    this.relayMsgId = '',
    this.localTransferState = '',
    this.zvonok = '',
    this.zvonokSek = 0,
  });

  /// Уникальный id пакета (он же — ключ на ретрансляторе).
  final String msgId;

  /// KON-ID собеседника, с которым идёт диалог.
  final String peerKonId;

  /// `true` — писал я, `false` — пришло от собеседника.
  final bool fromMe;

  final DateTime sentAt;

  /// Зашифрованный пакет (base64url без `=`). Пусто у вложения.
  final String ciphertext;

  /// Локальный путь к вложению (пусто у текста).
  final String attachmentPath;
  final String attachmentName;
  final String attachmentMime;
  final int attachmentSize;

  /// Relay has not yet acknowledged acceptance of this outgoing attachment.
  final bool deliveryPending;

  /// Relay packet id for deduplication. For text it usually equals [msgId];
  /// for an attachment it differs because the attachment id also names its file.
  final String relayMsgId;

  /// Small, locally encrypted outbox/transfer descriptor. It is empty after a
  /// transfer completes. Secrets inside it are additionally wrapped by
  /// [KonHistory] before this model is persisted.
  final String localTransferState;

  /// Запись о звонке: пусто — обычное сообщение, `out`/`in` — звонок.
  final String zvonok;

  /// Длительность разговора (0 — не состоялся / пропущен).
  final int zvonokSek;

  /// Вложение есть, если уже есть путь к файлу ИЛИ хотя бы имя файла —
  /// тогда входящий файл ещё качается, но пузырь (с ползунком) уже виден.
  bool get estVlozhenie =>
      attachmentPath.isNotEmpty || attachmentName.isNotEmpty;
  bool get etoZvonok => zvonok.isNotEmpty;

  /// Копия с другим шифртекстом — нужна при переносе истории на локальный
  /// ключ (старое сообщение прочитали и переложили в новый формат).
  KonMessage copyWith({
    String? ciphertext,
    String? attachmentPath,
    String? attachmentName,
    String? attachmentMime,
    int? attachmentSize,
    bool? deliveryPending,
    String? relayMsgId,
    String? localTransferState,
  }) =>
      KonMessage(
        msgId: msgId,
        peerKonId: peerKonId,
        fromMe: fromMe,
        sentAt: sentAt,
        ciphertext: ciphertext ?? this.ciphertext,
        attachmentPath: attachmentPath ?? this.attachmentPath,
        attachmentName: attachmentName ?? this.attachmentName,
        attachmentMime: attachmentMime ?? this.attachmentMime,
        attachmentSize: attachmentSize ?? this.attachmentSize,
        deliveryPending: deliveryPending ?? this.deliveryPending,
        relayMsgId: relayMsgId ?? this.relayMsgId,
        localTransferState: localTransferState ?? this.localTransferState,
        zvonok: zvonok,
        zvonokSek: zvonokSek,
      );

  Map<String, Object?> toJson() => {
        'msgId': msgId,
        'peerKonId': peerKonId,
        'fromMe': fromMe,
        'sentAt': sentAt.millisecondsSinceEpoch,
        'ciphertext': ciphertext,
        'attachmentPath': attachmentPath,
        'attachmentName': attachmentName,
        'attachmentMime': attachmentMime,
        'attachmentSize': attachmentSize,
        'deliveryPending': deliveryPending,
        'relayMsgId': relayMsgId,
        'localTransferState': localTransferState,
        'zvonok': zvonok,
        'zvonokSek': zvonokSek,
      };

  static KonMessage? fromJson(Map<String, dynamic> j) {
    final msgId = j['msgId'];
    final peer = j['peerKonId'];
    final fromMe = j['fromMe'];
    final sentAt = j['sentAt'];
    final ciphertext = j['ciphertext'];
    if (msgId is! String ||
        peer is! String ||
        fromMe is! bool ||
        sentAt is! int ||
        ciphertext is! String) {
      return null;
    }
    return KonMessage(
      msgId: msgId,
      peerKonId: peer,
      fromMe: fromMe,
      sentAt: DateTime.fromMillisecondsSinceEpoch(sentAt),
      ciphertext: ciphertext,
      attachmentPath: j['attachmentPath'] as String? ?? '',
      attachmentName: j['attachmentName'] as String? ?? '',
      attachmentMime: j['attachmentMime'] as String? ?? '',
      attachmentSize: (j['attachmentSize'] as num?)?.toInt() ?? 0,
      deliveryPending: j['deliveryPending'] as bool? ?? false,
      relayMsgId: j['relayMsgId'] as String? ?? '',
      localTransferState: j['localTransferState'] as String? ?? '',
      zvonok: j['zvonok'] as String? ?? '',
      zvonokSek: (j['zvonokSek'] as num?)?.toInt() ?? 0,
    );
  }
}

/// Свежий id пакета — 128 случайных бит шестнадцатеричной строкой.
///
/// Своего генератора UUID в зависимостях нет; ретранслятору достаточно
/// уникальности, а не формата UUID v4.
String newKonMsgId() {
  final r = Random.secure();
  final bytes = List<int>.generate(16, (_) => r.nextInt(256));
  return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
}
