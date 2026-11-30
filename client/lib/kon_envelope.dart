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

  static String profile({required String name, required String avatar}) =>
      jsonEncode({'k': 'profile', 'name': name, 'avatar': avatar});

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
      jsonEncode({'k': 'file_offer', 'fid': fid, 'name': name, 'mime': mime, 'size': size});

  /// Получатель согласился — можно слать куски.
  static String fileOk(String fid) => jsonEncode({'k': 'file_ok', 'fid': fid});

  /// Получатель отказался.
  static String fileNo(String fid) => jsonEncode({'k': 'file_no', 'fid': fid});

  /// Сигнальный пакет прямого канала (SDP/ICE) — внутри обычного шифрования.
  static String p2p(String json) => jsonEncode({'k': 'p2p', 'd': json});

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
        if (k == 'p2p') {
          return KonParsed(kind: 'p2p', data: d['d'] as String? ?? '');
        }
      }
    } catch (_) {
      // не JSON — старый формат, ниже вернём как текст
    }
    return KonParsed(kind: 'msg', text: plain);
  }
}
