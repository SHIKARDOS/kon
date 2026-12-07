import 'dart:convert';

/// Разобранное содержимое зашифрованного пакета KON.
class KonParsed {
  const KonParsed({
    required this.kind,
    this.text = '',
    this.name = '',
    this.avatar = '',
    this.fid = '',
    this.mime = '',
    this.size = 0,
    this.total = 0,
    this.index = 0,
    this.data = '',
    this.proto = 0,
    this.pq = '',
    this.indexes = const <int>[],
    this.sha = '',
    this.capability = '',
  });

  /// `msg` — текст, `profile` — имя/аватар, `file` — кусок файла.
  final String kind;
  final String text;
  final String name;
  final String avatar;
  final String fid;
  final String mime;
  final int size;
  final int total;
  final int index;
  final String data;

  /// Версия протокола отправителя (только в профиле). 0 — старая сборка.
  final int proto;

  /// Постквантовый публичный ключ из профиля (base64). Пусто — нет.
  final String pq;

  /// Какие куски файла просит получатель (`file_need`).
  final List<int> indexes;

  /// SHA-256 открытого текста блоба (`blob`) — для сверки после скачивания.
  final String sha;

  /// Bearer capability, encrypted end-to-end inside the blob reference envelope.
  final String capability;
}

/// Внутреннее содержимое зашифрованного пакета KON.
///
/// Сервер видит только шифротекст; открытый текст — маленький JSON:
///   `{"k":"msg","text":"Привет"}` — обычное сообщение;
///   `{"k":"profile","name":"Петя","avatar":"<base64>"}` — смена профиля;
///   `{"k":"file","fid":"…","name":"photo.jpg","mime":"image/jpeg",
///     "size":123,"total":3,"index":0,"data":"<base64 куска>"}` — вложение.
///
/// Старые сообщения (до профилей/файлов) шли просто текстом — [parse] тоже
/// понимает: не JSON → считаем сообщением.
class KonEnvelope {
  KonEnvelope._();

  static String textMsg(String text) => jsonEncode({'k': 'msg', 'text': text});

  /// [proto] — версия протокола отправителя. По ней собеседник узнаёт, что
  /// нам можно слать выровненные пакеты, не дожидаясь новой ссылки.
  static String profile({
    required String name,
    required String avatar,
    int proto = 3,
    String pq = '',
  }) =>
      jsonEncode({
        'k': 'profile',
        'name': name,
        'avatar': avatar,
        'v': proto,
        if (pq.isNotEmpty) 'pq': pq,
      });

  static String fileChunk({
    required String fid,
    required String name,
    required String mime,
    required int size,
    required int total,
    required int index,
    required String data,
  }) =>
      jsonEncode({
        'k': 'file',
        'fid': fid,
        'name': name,
        'mime': mime,
        'size': size,
        'total': total,
        'index': index,
        'data': data,
      });

  /// Приглашение получить большой файл: получатель сам решает.
  static String fileOffer({
    required String fid,
    required String name,
    required String mime,
    required int size,
  }) =>
      jsonEncode({
        'k': 'file_offer',
        'fid': fid,
        'name': name,
        'mime': mime,
        'size': size
      });

  /// Получатель согласился — можно слать куски.
  static String fileOk(String fid) => jsonEncode({'k': 'file_ok', 'fid': fid});

  /// Получатель отказался.
  static String fileNo(String fid) => jsonEncode({'k': 'file_no', 'fid': fid});

  /// ПЕРЕСЛАТЬ КУСКИ: получатель не увидел эти номера.
  ///
  /// Нужно для больших файлов: один потерянный кусок раньше означал, что файл
  /// не соберётся никогда. Теперь получатель называет номера — отправитель
  /// досылает ровно их (слово Юрия 03.12.2026).
  static String fileNeed(String fid, List<int> indexes) =>
      jsonEncode({'k': 'file_need', 'fid': fid, 'i': indexes});

  /// БОЛЬШОЙ ФАЙЛ ЧЕРЕЗ БЛОБ-КАНАЛ. Сообщение несёт только ссылку и ключ:
  ///   id — блоб на релее, key — ключ шифрования файла (base64),
  ///   size — размер открытого файла, sha — его SHA-256.
  static String blob({
    required String id,
    required String key,
    required String name,
    required String mime,
    required int size,
    required String sha,
    required String capability,
  }) =>
      jsonEncode({
        'k': 'blob',
        'id': id,
        'key': key,
        'name': name,
        'mime': mime,
        'size': size,
        'sha': sha,
        if (capability.isNotEmpty) 'cap': capability,
      });

  /// Сигнальный пакет прямого канала (SDP/ICE) — внутри обычного шифрования.
  static String p2p(String json) => jsonEncode({'k': 'p2p', 'd': json});

  /// ПРОСЬБА НАЧАТЬ НОВУЮ СЕССИЮ.
  ///
  /// Шлётся старым ключом (он есть всегда), когда мы не смогли прочитать
  /// пакет собеседника: например, он перезапустился, у него новая сессия, а
  /// наши пакеты он уже не узнаёт. Получатель сбрасывает сессии и присылает
  /// профиль — первое сообщение новой сессии с эфемерным ключом. Так связь
  /// восстанавливается сама, а не превращается в «…» (03.12.2026).
  static String rekey() => jsonEncode({'k': 'rekey'});

  static KonParsed parse(String plain) {
    try {
      final d = jsonDecode(plain);
      if (d is Map<String, dynamic>) {
        final k = d['k'];
        if (k == 'msg') {
          return KonParsed(kind: 'msg', text: d['text'] as String? ?? '');
        }
        if (k == 'profile') {
          return KonParsed(
            kind: 'profile',
            name: d['name'] as String? ?? '',
            avatar: d['avatar'] as String? ?? '',
            proto: (d['v'] as num?)?.toInt() ?? 0,
            pq: d['pq'] as String? ?? '',
          );
        }
        if (k == 'file') {
          return KonParsed(
            kind: 'file',
            fid: d['fid'] as String? ?? '',
            name: d['name'] as String? ?? '',
            mime: d['mime'] as String? ?? '',
            size: (d['size'] as num?)?.toInt() ?? 0,
            total: (d['total'] as num?)?.toInt() ?? 1,
            index: (d['index'] as num?)?.toInt() ?? 0,
            data: d['data'] as String? ?? '',
          );
        }
        if (k == 'file_offer') {
          return KonParsed(
            kind: 'file_offer',
            fid: d['fid'] as String? ?? '',
            name: d['name'] as String? ?? '',
            mime: d['mime'] as String? ?? '',
            size: (d['size'] as num?)?.toInt() ?? 0,
          );
        }
        if (k == 'file_ok') {
          return KonParsed(kind: 'file_ok', fid: d['fid'] as String? ?? '');
        }
        if (k == 'file_no') {
          return KonParsed(kind: 'file_no', fid: d['fid'] as String? ?? '');
        }
        if (k == 'file_need') {
          final syrye = (d['i'] as List?) ?? const [];
          return KonParsed(
            kind: 'file_need',
            fid: d['fid'] as String? ?? '',
            indexes: [
              for (final x in syrye)
                if (x is num) x.toInt()
            ],
          );
        }
        if (k == 'blob') {
          return KonParsed(
            kind: 'blob',
            fid: d['id'] as String? ?? '',
            data: d['key'] as String? ?? '',
            name: d['name'] as String? ?? '',
            mime: d['mime'] as String? ?? '',
            size: (d['size'] as num?)?.toInt() ?? 0,
            sha: d['sha'] as String? ?? '',
            capability: d['cap'] as String? ?? '',
          );
        }
        if (k == 'p2p') {
          return KonParsed(kind: 'p2p', data: d['d'] as String? ?? '');
        }
        if (k == 'rekey') {
          return const KonParsed(kind: 'rekey');
        }
      }
    } catch (_) {
      // Не разобралось. Если строка начинается как наш конверт — это НЕ текст
      // и не старое сообщение, а обрубок (например, слишком большой кусок
      // файла). Такой пакет надо выбросить, а не показывать куском текста.
      if (plain.startsWith('{"k":')) {
        return const KonParsed(kind: 'broken');
      }
      // Иначе — старый формат: до конвертов сообщения шли просто текстом.
    }
    return KonParsed(kind: 'msg', text: plain);
  }
}
