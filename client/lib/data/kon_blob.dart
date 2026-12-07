import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:math';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:web_socket_channel/io.dart';
import 'package:web_socket_channel/web_socket_channel.dart';

/// БЛОБ-КАНАЛ KON.
///
/// Большие файлы (музыка, видео) не гоняются через очередь сообщений — им
/// отведён отдельный WebSocket `/blob/{kon_id}`. Байты идут БИНАРНЫМИ кадрами,
/// без base64 и JSON на каждый кусок, и оседают на релее ФАЙЛОМ, а не в SQLite
/// (это убирает и падения релея, и задыхающийся планшет). Релей хранит только
/// шифротекст, ключ едет в сообщении — сервер его не видит.
///
/// Схема как у Signal/WhatsApp: файл шифруется одним случайным ключом, блоб
/// загружается на релей, а сообщение несёт ссылку на блоб + ключ + размер + сумму.
/// Одна очередь сообщений сокета. Ни одно сообщение не теряется: приёмник
/// подписан один раз, а читают из очереди по очереди и авторизация, и сама
/// операция блоба. Раньше здесь был broadcast-поток — он молча ронял кадры,
/// когда в момент прихода не было слушателя (голосовые перестали доходить).
class _BlobInbox {
  final _ochered = <dynamic>[];
  final _zhdushchie = <Completer<void>>[];
  Object? _oshibka;
  bool _zakryt = false;

  void add(dynamic v) {
    _ochered.add(v);
    _razbudit();
  }

  void addError(Object e, StackTrace _) {
    _oshibka = e;
    _razbudit();
  }

  void close() {
    _zakryt = true;
    _razbudit();
  }

  void _razbudit() {
    for (final c in _zhdushchie) {
      if (!c.isCompleted) c.complete();
    }
    _zhdushchie.clear();
  }

  Future<dynamic> next() async {
    while (_ochered.isEmpty && _oshibka == null && !_zakryt) {
      final c = Completer<void>();
      _zhdushchie.add(c);
      await c.future;
    }
    return _zabrat();
  }

  /// Читает следующее сообщение, но не дольше [timeout].
  ///
  /// В отличие от `next().timeout(...)` не «протекает» ожидающим: по таймауту
  /// убираем себя из очереди и бросаем TimeoutException, не съедая чужое
  /// сообщение (иначе при откате на старый релей сообщения терялись бы).
  Future<dynamic> nextTimeout(Duration timeout) async {
    while (_ochered.isEmpty && _oshibka == null && !_zakryt) {
      final c = Completer<void>();
      _zhdushchie.add(c);
      try {
        await c.future.timeout(timeout);
      } on TimeoutException {
        _zhdushchie.remove(c);
        rethrow;
      }
    }
    return _zabrat();
  }

  dynamic _zabrat() {
    if (_ochered.isNotEmpty) return _ochered.removeAt(0);
    if (_oshibka != null) {
      final e = _oshibka!;
      _oshibka = null;
      throw e;
    }
    throw StateError('blob socket closed');
  }
}

class _BlobSocket {
  _BlobSocket(this._channel, this._sub, this._inbox);

  final WebSocketChannel _channel;
  final StreamSubscription<dynamic> _sub;
  final _BlobInbox _inbox;

  WebSocketSink get sink => _channel.sink;

  Future<dynamic> next() => _inbox.next();

  Future<dynamic> nextTimeout(Duration timeout) => _inbox.nextTimeout(timeout);

  Future<void> close() async {
    await _sub.cancel();
    await _channel.sink.close();
  }
}

class KonBlob {
  KonBlob({
    required this.server,
    required this.konId,
    required this.authenticate,
    required this.peerKonId,
    Future<WebSocketChannel?> Function(Uri uri)? connectChannel,
  }) : _connectChannel = connectChannel;

  final Uri server;
  final String konId;
  final String peerKonId;

  /// Completes the relay's auth_need → proof → auth_ok exchange on this socket.
  /// [next] читает следующее сообщение сокета; [sink] — куда слать ответ.
  final Future<bool> Function(
      Future<dynamic> Function() next, WebSocketSink sink) authenticate;

  /// Инъекция канала для тестов: вместо реального WebSocket открывается [uri]
  /// через этот колбэк. В бою null — работает обычный `WebSocketChannel.connect`.
  final Future<WebSocketChannel?> Function(Uri uri)? _connectChannel;

  static const int chunk = 512 * 1024;

  /// Максимум неподтверждённых байт «в полёте» при загрузке.
  ///
  /// Клиент пишет в сокет не быстрее, чем релей подтверждает приём (`blob_ack`
  /// с серверным смещением). Иначе 430 МБ за секунды оседали бы в локальном
  /// буфере WebSocket, полоса прыгала до 100%, а память раздувалась.
  static const int oknoBajt = 4 * 1024 * 1024;

  static const Map<String, List<String>> _zapasnyeIp = {
    'kon.shikardos.net': ['84.54.30.49'],
  };

  static const _ozhidanie = Duration(seconds: 12);

  Uri get _uri => server.resolve('/blob/$konId');

  Future<WebSocketChannel?> _otkryt(Uri uri) async {
    try {
      final ch = WebSocketChannel.connect(uri);
      await ch.ready.timeout(_ozhidanie);
      return ch;
    } catch (e) {
      debugPrint('KON блоб: не открылось $uri — ${e.runtimeType}');
      return null;
    }
  }

  Future<WebSocketChannel?> _otkrytPoIp(Uri uri, String ip) async {
    try {
      final client = HttpClient();
      client.connectionFactory = (url, proxyHost, proxyPort) {
        final socketFuture = Socket.connect(ip, url.hasPort ? url.port : 443);
        return Future<ConnectionTask<Socket>>.value(
          ConnectionTask.fromSocket(socketFuture, () {
            socketFuture.then((s) => s.destroy()).catchError((_) {});
          }),
        );
      };
      final ch = IOWebSocketChannel.connect(uri, customClient: client);
      await ch.ready.timeout(_ozhidanie);
      return ch;
    } catch (e) {
      debugPrint('KON блоб: по IP $ip не вышло — ${e.runtimeType}');
      return null;
    }
  }

  Future<_BlobSocket> _open() async {
    final uri = _uri;
    final host = uri.host;
    final ips = _zapasnyeIp[host] ?? const <String>[];
    WebSocketChannel? ch;
    final inject = _connectChannel;
    if (inject != null) {
      ch = await inject(uri);
    } else {
      for (final port in const [443, 8443]) {
        final kandidat = port == 443 ? uri : uri.replace(port: 8443);
        ch = await _otkryt(kandidat);
        if (ch != null) break;
      }
      if (ch == null) {
        for (final ip in ips) {
          for (final port in const [443, 8443]) {
            ch = await _otkrytPoIp(uri.replace(port: port), ip);
            if (ch != null) break;
          }
          if (ch != null) break;
        }
      }
    }
    if (ch == null) {
      throw StateError('блоб-канал не открылся: $host');
    }
    // Одна подписка на весь срок жизни сокета: сообщения складываются в
    // очередь и не теряются ни во время авторизации, ни во время операции.
    final inbox = _BlobInbox();
    final sub = ch.stream.listen(
      inbox.add,
      onError: inbox.addError,
      onDone: inbox.close,
    );
    if (!await authenticate(inbox.next, ch.sink)) {
      await sub.cancel();
      await ch.sink.close();
      throw StateError('relay blob authentication failed');
    }
    return _BlobSocket(ch, sub, inbox);
  }

  static String _hex(int bytes) {
    final r = Random.secure();
    final b = StringBuffer();
    for (var i = 0; i < bytes; i++) {
      b.write(r.nextInt(16).toRadixString(16));
    }
    return b.toString();
  }

  /// Stable id for an upload that may resume after a process restart.
  static String novyjId() => _hex(32);

  /// Сколько байт блоба уже лежит на релее (для возобновления).
  Future<int> stat(String blobId, String capability) async {
    final ch = await _open();
    try {
      ch.sink.add(jsonEncode({
        'type': 'blob_stat',
        'blob_id': blobId,
        'recipient': peerKonId,
        'cap': capability,
      }));
      while (true) {
        final d = await ch.next().timeout(const Duration(seconds: 15));
        if (d is! String) continue;
        final j = jsonDecode(d);
        if (j is! Map) continue;
        if (j['type'] == 'blob_stat') {
          return (j['size'] as num?)?.toInt() ?? 0;
        }
        if (j['type'] == 'blob_err') {
          throw StateError('${j['why']}');
        }
      }
    } finally {
      await ch.close();
    }
  }

  /// Загрузить [src] на релей и вернуть id блоба. [obnovit] — прогресс.
  Future<String> upload(
    File src, {
    String? blobId,
    required String capability,
    void Function(int got, int total)? obnovit,
  }) async {
    final bid = blobId ?? _hex(32);
    final total = await src.length();

    // Возобновление: спрашиваем, сколько релей уже принял (только для докачки).
    int start = 0;
    if (blobId != null) {
      try {
        start = await stat(bid, capability);
      } catch (_) {
        start = 0;
      }
    }
    if (start > total) {
      throw StateError('relay blob is larger than source ($start > $total)');
    }

    final ch = await _open();
    try {
      ch.sink.add(jsonEncode({
        'type': 'blob_put',
        'blob_id': bid,
        'recipient': peerKonId,
        'cap': capability,
        'size': total,
        'offset': start,
      }));
      final raf = await src.open();
      var got = start;
      if (start > 0) {
        await raf.setPosition(start);
      }
      try {
        while (got < total) {
          final c = await raf.read(chunk);
          if (c.isEmpty) break;
          ch.sink.add(c);
          got += c.length;
          obnovit?.call(got, total);
        }
      } finally {
        await raf.close();
      }
      while (true) {
        final d = await ch.next().timeout(const Duration(minutes: 20));
        if (d is List<int>) {
          throw StateError('unexpected binary frame while awaiting blob ACK');
        }
        if (d is! String) continue;
        final j = jsonDecode(d);
        if (j is! Map) continue;
        if (j['type'] == 'blob_ok') {
          final acceptedSize = (j['size'] as num?)?.toInt();
          if (acceptedSize != null && acceptedSize != total) {
            throw StateError('relay accepted $acceptedSize/$total bytes');
          }
          return j['blob_id'] as String? ?? bid;
        }
        if (j['type'] == 'blob_err') {
          throw StateError('${j['why']}');
        }
      }
    } finally {
      await ch.close();
    }
  }

  /// Загрузить ПОТОК шифротекста (шифрование и отправка идут одновременно).
  ///
  /// Так мы больше не ждём, пока зашифруется весь файл: кусок зашифровался —
  /// тут же ушёл. Плюс не нужен временный файл на диске (03.12.2026).
  ///
  /// Прогресс [obnovit] отражает ТОЛЬКО байты, подтверждённые релеем (`blob_ack`
  /// с серверным смещением), а не момент записи в локальный буфер
  /// `WebSocket.add()`. Запись ограничена окном [oknoBajt]: пока релей не
  /// подтвердил хвост, мы не пишем дальше — поэтому полоса не прыгает до 100%
  /// за секунды и не зависает на 100%, а память не раздувается на весь файл.
  Future<String> uploadStream(
    Stream<List<int>> istochnik,
    int total, {
    String? blobId,
    bool fresh = false,
    required String capability,
    void Function(int got, int total)? obnovit,
  }) async {
    final bid = blobId ?? _hex(32);
    int start = 0;
    // Для новой загрузки (нет blobId) релею ещё нечего отдавать — пропускаем
    // лишний round-trip `blob_stat`, который тормозил отправку голосовых/фото.
    if (blobId != null && !fresh) {
      try {
        start = await stat(bid, capability);
      } catch (_) {
        start = 0;
      }
    }
    if (start > total) {
      throw StateError('relay blob is larger than stream ($start > $total)');
    }
    final ch = await _open();
    try {
      ch.sink.add(jsonEncode({
        'type': 'blob_put',
        'blob_id': bid,
        'recipient': peerKonId,
        'cap': capability,
        'size': total,
        'offset': start,
      }));

      // Подтверждённое релеем смещение двигает прогресс; [sent] — сколько мы
      // записали в сокет (двигает окно отправки).
      var confirmed = start;
      var sent = start;
      var skipped = 0;
      final iterator = StreamIterator<List<int>>(istochnik);
      var istochnikOkonchen = false;

      while (true) {
        // Пишем, пока в окне есть место. Релей подтверждает приём с шагом
        // blob_ack — с каждым подтверждением окно сдвигается дальше.
        while (!istochnikOkonchen && (sent - confirmed) < oknoBajt) {
          if (!await iterator.moveNext()) {
            istochnikOkonchen = true;
            break;
          }
          var kusok = iterator.current;
          if (skipped < start) {
            final skip = (start - skipped).clamp(0, kusok.length);
            skipped += skip;
            if (skip == kusok.length) continue;
            kusok = kusok.sublist(skip);
          }
          ch.sink.add(kusok);
          sent += kusok.length;
        }
        if (istochnikOkonchen && sent < total) {
          throw StateError('stream length mismatch ($sent/$total)');
        }

        // Читаем подтверждения релея (blob_ack / blob_ok / blob_err).
        // Пока есть что слать — ждём ack недолго: если релей их не шлёт (старая
        // версия без blob_ack), открываем окно и продолжаем, а не зависаем.
        final bool zhdemFinal = sent >= total;
        final Duration timeout = zhdemFinal
            ? const Duration(minutes: 20)
            : const Duration(seconds: 10);
        dynamic d;
        try {
          d = await ch.nextTimeout(timeout);
        } on TimeoutException {
          if (zhdemFinal) rethrow;
          confirmed = sent;
          obnovit?.call(confirmed, total);
          continue;
        }
        if (d is List<int>) {
          throw StateError('unexpected binary frame while awaiting blob ACK');
        }
        if (d is! String) continue;
        dynamic j;
        try {
          j = jsonDecode(d);
        } catch (_) {
          continue;
        }
        if (j is! Map) continue;
        final tip = j['type'];
        if (tip == 'blob_ack') {
          final ackGot = (j['got'] as num?)?.toInt() ?? confirmed;
          if (ackGot > confirmed) {
            confirmed = ackGot;
            obnovit?.call(confirmed, total);
          }
        } else if (tip == 'blob_ok') {
          final acceptedSize = (j['size'] as num?)?.toInt();
          if (acceptedSize != null && acceptedSize != total) {
            throw StateError('relay accepted $acceptedSize/$total bytes');
          }
          if (skipped < start || sent != total) {
            throw StateError(
                'stream length/offset mismatch ($sent/$total, skipped $skipped/$start)');
          }
          return j['blob_id'] as String? ?? bid;
        } else if (tip == 'blob_err') {
          throw StateError('${j['why']}');
        }
      }
    } finally {
      await ch.close();
    }
  }

  /// Скачать блоб [blobId] в [dest]. [size] — размер ШИФРОТЕКСТА (см.
  /// [KonBlobCrypto.razmerBloba]). Живучий: продолжает с последнего полного
  /// 512-КБ куска после обрыва или перезапуска приложения. Удаление серверной
  /// копии — отдельный [confirmDownloaded] после локальной проверки и записи.
  Future<int> download(
    String blobId,
    File dest,
    int size, {
    required String capability,
    void Function(int got, int total)? obnovit,
  }) async {
    // Keep complete transport chunks across retries and process restarts.
    // A kill during a chunk write can leave a partial tail; drop only that tail.
    final raf = await dest.open(mode: FileMode.append);
    var got = await raf.length();
    try {
      if (got > size) {
        await raf.truncate(size);
        got = size;
      } else if (got < size && got % chunk != 0) {
        got = (got ~/ chunk) * chunk;
        await raf.truncate(got);
      }
      while (got < size) {
        var udalos = false;
        for (var popytka = 0; popytka < 4 && !udalos; popytka++) {
          try {
            got = await _kachat(blobId, raf, size, got, capability, obnovit);
            udalos = true;
          } catch (e) {
            debugPrint(
                'KON блоб: сеанс оборвался на $got (попытка $popytka) — $e');
            got = await raf.length();
            if (got < size && got % chunk != 0) {
              got = (got ~/ chunk) * chunk;
              await raf.truncate(got);
            }
            await Future<void>.delayed(const Duration(seconds: 2));
          }
        }
        if (!udalos) {
          throw StateError('блоб не докачался: оборвался на $got из $size');
        }
      }
      return got;
    } finally {
      await raf.close();
    }
  }

  Future<void> confirmDownloaded(String blobId, int size, String capability) =>
      _confirmDownloaded(blobId, size, capability);

  Future<void> _confirmDownloaded(
      String blobId, int size, String capability) async {
    final ch = await _open();
    try {
      ch.sink.add(jsonEncode({
        'type': 'blob_done',
        'blob_id': blobId,
        // Получатель подтверждает СЕБЯ как recipient_id владения blob.
        'recipient': konId,
        'cap': capability,
        'size': size,
      }));
      while (true) {
        final d = await ch.next().timeout(const Duration(seconds: 15));
        if (d is! String) continue;
        final j = jsonDecode(d);
        if (j is! Map) continue;
        if (j['type'] == 'blob_done_ack' && j['blob_id'] == blobId) return;
        if (j['type'] == 'blob_err') throw StateError('${j['why']}');
      }
    } finally {
      await ch.close();
    }
  }

  /// Один «сеанс» канала: качаем от [start] до [size] или до обрыва.
  Future<int> _kachat(
    String blobId,
    RandomAccessFile raf,
    int size,
    int start,
    String capability,
    void Function(int got, int total)? obnovit,
  ) async {
    final ch = await _open();
    var got = start;
    try {
      while (got < size) {
        final nuzhno = size - got < chunk ? size - got : chunk;
        ch.sink.add(jsonEncode({
          'type': 'blob_get',
          'blob_id': blobId,
          // Получатель подтверждает СЕБЯ как recipient_id владения blob.
          'recipient': konId,
          'cap': capability,
          'offset': got,
          'length': nuzhno,
        }));
        // Бинарный кусок приходит раньше текстового blob_end — читаем по порядку.
        List<int> b = const [];
        while (true) {
          final d = await ch.next().timeout(const Duration(seconds: 30));
          if (d is List<int>) {
            b = d;
            break;
          }
          if (d is String) {
            final j = jsonDecode(d);
            if (j is Map && j['type'] == 'blob_err') {
              throw StateError('${j['why']}');
            }
          }
        }
        if (b.length != nuzhno) {
          throw StateError(
              'blob range length mismatch: ${b.length} != $nuzhno');
        }
        await raf.setPosition(got);
        await raf.writeFrom(b);
        got += b.length;
        while (true) {
          final d = await ch.next().timeout(const Duration(seconds: 30));
          if (d is! String) continue;
          final j = jsonDecode(d);
          if (j is! Map) continue;
          if (j['type'] == 'blob_err') throw StateError('${j['why']}');
          if (j['type'] == 'blob_end') {
            if (j['blob_id'] != blobId ||
                (j['size'] as num?)?.toInt() != size ||
                (j['offset'] as num?)?.toInt() != got ||
                j['complete'] != (got >= size)) {
              throw StateError('invalid blob_end acknowledgement: $j');
            }
            break;
          }
        }
        obnovit?.call(got, size);
      }
      return got;
    } finally {
      await ch.close();
    }
  }
}

/// ШИФРОВАНИЕ БЛОБА — файл целиком одним случайным ключом, кусками AES-256-GCM.
///
/// Ключ (32 байта) живёт только у собеседников и едет в сообщении. Релей видит
/// только шифротекст. Каждый кусок подписан своим GCM-тегом: порча любого байта
/// обнаруживается при расшифровке.
class KonBlobCrypto {
  KonBlobCrypto._();

  static const int chunk = 512 * 1024;

  /// Нативный AES-GCM (Android) — тяжёлая работа уходит в kon/native_crypto,
  /// чтобы не жечь CPU чистым Dart на 32-битном ARMv7. На остальных платформах
  /// канала нет — методы сами откатываются на чистый Dart.
  static const MethodChannel _native = MethodChannel('kon/native_crypto');

  /// Размер ШИФРОТЕКСТА блоба по размеру открытого файла.
  ///
  /// Каждый кусок открытого текста обрастает nonce (12 Б) и GCM-тегом (16 Б),
  /// то есть +28 байт на кусок. Скачивать надо именно столько, иначе файл
  /// обрежется и сумма не сойдётся (нашёл 03.12.2026).
  static int razmerBloba(int plainSize) {
    final kuskov = (plainSize + chunk - 1) ~/ chunk;
    return plainSize + kuskov * 28;
  }

  static Uint8List novyjKlyuch() {
    final r = Random.secure();
    return Uint8List.fromList(List.generate(32, (_) => r.nextInt(256)));
  }

  /// Одна метка на файл: 8 случайных байт, дальше — номер куска (4 байта).
  static Uint8List _nonce(Uint8List metka, int i) => Uint8List.fromList([
        ...metka,
        (i >> 24) & 0xFF,
        (i >> 16) & 0xFF,
        (i >> 8) & 0xFF,
        i & 0xFF,
      ]);

  /// Зашифровать [src] в [dst]. Возвращает SHA-256 ОТКРЫТОГО текста (для
  /// проверки на другой стороне). На Android шифрует нативно AES-GCM с
  /// аппаратным ускорением; без нативного канала — чистый Dart в изоляте.
  static Future<String> zashifrovat(File src, File dst, List<int> key) async {
    if (Platform.isAndroid) {
      final sha = await _zashifrovatNative(src, dst, key);
      if (sha != null) return sha;
    }
    return Isolate.run(
        () => _zashifrovatVnutri(src.path, dst.path, List<int>.from(key)));
  }

  /// Зашифровать файл [src] в [dst] ЦЕЛИКОМ — на Android нативно, иначе в
  /// отдельном изоляте. Формат тот же, что у potokShifra/zashifrovat;
  /// возвращает SHA-256 открытого текста для сверки у получателя.
  static Future<String> zashifrovatVOtdelno(File src, File dst, List<int> key) =>
      zashifrovat(src, dst, key);

  static Future<String> _zashifrovatVnutri(
      String srcPath, String dstPath, List<int> key) async {
    final aes = AesGcm.with256bits();
    final sk = SecretKey(key);
    final metka = Uint8List.fromList(
        List.generate(8, (_) => Random.secure().nextInt(256)));
    final raf = await File(srcPath).open();
    final out = File(dstPath).openWrite();
    final hasher = Sha256().newHashSink();
    var i = 0;
    try {
      while (true) {
        final c = await raf.read(chunk);
        if (c.isEmpty) break;
        hasher.add(c);
        final box =
            await aes.encrypt(c, secretKey: sk, nonce: _nonce(metka, i));
        out.add(box.nonce);
        out.add(box.cipherText);
        out.add(box.mac.bytes);
        i++;
      }
    } finally {
      await raf.close();
      await out.flush();
      await out.close();
    }
    hasher.close();
    final h = await hasher.hash();
    return base64Encode(h.bytes);
  }

  /// ПОТОК ШИФРОТЕКСТА: читаем файл кусками, шифруем и сразу отдаём наружу.
  ///
  /// Пока поток вычитывается до конца, отправитель уже грузит куски на релей —
  /// поэтому больше нет паузы «сначала зашифруем весь файл». В конце отдаём
  /// SHA-256 открытого текста для сверки у получателя. Каждый кусок шифруется
  /// В ОТДЕЛЬНОМ ПОТОКЕ, чтобы не замораживать интерфейс (03.12.2026).
  static Stream<List<int>> potokShifra(
    File src,
    List<int> key, {
    Uint8List? nonceSeed,
    List<Uint8List>? chunkHashes,
    void Function(String sha)? gotov,
  }) async* {
    final metka = nonceSeed == null
        ? Uint8List.fromList(
            List.generate(8, (_) => Random.secure().nextInt(256)))
        : Uint8List.fromList(nonceSeed);
    if (metka.length != 8) {
      throw ArgumentError.value(metka.length, 'nonceSeed.length', 'must be 8');
    }
    final hasher = Platform.isAndroid ? null : Sha256().newHashSink();
    final nativeFileSha = Platform.isAndroid
        ? _nativeFileSha256(src.path)
        : null;
    final kl = Uint8List.fromList(key);
    final raf = await src.open();
    var i = 0;
    try {
      while (true) {
        final c = await raf.read(chunk);
        if (c.isEmpty) break;
        if (nativeFileSha == null) hasher!.add(c);
        final nonce = _nonce(metka, i);
        final kusok = Platform.isAndroid
            ? (await const MethodChannel('kon/file_crypto').invokeMethod<Uint8List>('chunk', {
                'data': c, 'key': kl, 'nonce': nonce, 'digest': chunkHashes?[i],
              }))!
            : await _shifrKusok(c, kl, nonce);
        yield kusok;
        i++;
      }
    } finally {
      await raf.close();
    }
    String sha;
    if (nativeFileSha != null) {
      try {
        sha = base64Encode(_hexBytes(await nativeFileSha));
      } catch (_) {
        final fallback = Sha256().newHashSink();
        final input = await src.open();
        try {
          while (true) {
            final bytes = await input.read(chunk);
            if (bytes.isEmpty) break;
            fallback.add(bytes);
          }
        } finally {
          await input.close();
        }
        fallback.close();
        sha = base64Encode((await fallback.hash()).bytes);
      }
    } else {
      hasher!.close();
      sha = base64Encode((await hasher.hash()).bytes);
    }
    gotov?.call(sha);
  }

  static Future<String> _nativeFileSha256(String path) =>
      const MethodChannel('kon/native_crypto')
          .invokeMethod<String>('sha256File', {'path': path})
          .then((value) => value!);

  static List<int> _hexBytes(String value) => List<int>.generate(
        value.length ~/ 2,
        (index) => int.parse(value.substring(index * 2, index * 2 + 2), radix: 16),
      );

  /// Зашифровать один кусок. Живёт отдельно, чтобы выполняться в своём потоке.
  static Future<Uint8List> _shifrKusok(
    Uint8List data,
    Uint8List key,
    Uint8List nonce,
  ) async {
    final box = await AesGcm.with256bits()
        .encrypt(data, secretKey: SecretKey(key), nonce: nonce);
    final mac = box.mac.bytes;
    final out = Uint8List(12 + box.cipherText.length + mac.length);
    out.setRange(0, 12, nonce);
    out.setRange(12, 12 + box.cipherText.length, box.cipherText);
    out.setRange(12 + box.cipherText.length, out.length, mac);
    return out;
  }

  /// Расшифровать блоб [src] в [dst]. [size] — размер ОТКРЫТОГО файла (он едет
  /// в сообщении): по нему знаем, где кончается последний кусок. Возвращает
  /// SHA-256 открытого текста для сверки. [expectedSha] — ожидаемая сумма
  /// (base64): нативный канал сверяет её в том же проходе, что и расшифровку,
  /// поэтому отдельного прохода для SHA не нужно.
  static Future<String> rasshifrovat(
    File src,
    File dst,
    List<int> key,
    int size, {
    String? expectedSha,
  }) async {
    if (Platform.isAndroid) {
      final sha = await _rasshifrovatNative(src, dst, key, expectedSha);
      if (sha != null) return sha;
    }
    final sha = await Isolate.run(
      () => _rasshifrovatVnutri(src.path, dst.path, List<int>.from(key), size),
    );
    if (expectedSha != null && expectedSha.isNotEmpty && sha != expectedSha) {
      if (await dst.exists()) await dst.delete();
      throw StateError('сумма файла не сошлась');
    }
    return sha;
  }

  static Future<String> _rasshifrovatVnutri(
    String srcPath,
    String dstPath,
    List<int> key,
    int size,
  ) async {
    final aes = AesGcm.with256bits();
    final sk = SecretKey(key);
    final raf = await File(srcPath).open();
    final out = File(dstPath).openWrite();
    final hasher = Sha256().newHashSink();
    var got = 0;
    try {
      while (got < size) {
        final ost = size - got;
        final nuzhno = ost < chunk ? ost : chunk;
        final nonce = await raf.read(12);
        if (nonce.length < 12) break;
        final ct = await raf.read(nuzhno + 16);
        if (ct.length < nuzhno + 16) break;
        final box = SecretBox(
          ct.sublist(0, nuzhno),
          nonce: nonce,
          mac: Mac(ct.sublist(nuzhno)),
        );
        final clear = await aes.decrypt(box, secretKey: sk);
        hasher.add(clear);
        out.add(clear);
        got += clear.length;
      }
    } finally {
      await raf.close();
      await out.flush();
      await out.close();
    }
    hasher.close();
    final h = await hasher.hash();
    return base64Encode(h.bytes);
  }

  /// Нативное шифрование блоба целиком. Возвращает null, если канала нет
  /// (Windows/тесты) или он отказал — тогда вызывающий идёт чистым Dart.
  static Future<String?> _zashifrovatNative(
      File src, File dst, List<int> key) async {
    final nonceSeed = Uint8List.fromList(
        List.generate(8, (_) => Random.secure().nextInt(256)));
    try {
      final result = await _native.invokeMethod<Map<Object?, Object?>>(
        'encryptBlobFile',
        {
          'inputPath': src.path,
          'outputPath': dst.path,
          'key': Uint8List.fromList(key),
          'nonceSeed': nonceSeed,
        },
      );
      final hex = result?['sha256Hex'] as String?;
      if (hex == null || hex.isEmpty) return null;
      return _hexToBase64(hex);
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  /// Нативная расшифровка блоба целиком. Возвращает null, если канала нет
  /// или он отказал, — тогда вызывающий идёт чистым Dart.
  static Future<String?> _rasshifrovatNative(
      File src, File dst, List<int> key, String? expectedSha) async {
    var expectedHex = '';
    if (expectedSha != null && expectedSha.isNotEmpty) {
      try {
        expectedHex = _base64ToHex(expectedSha);
      } catch (_) {
        // Повреждённая ожидаемая сумма: отдаём чистому Dart, который сверяет
        // строки, и не роняем нативный путь.
        return null;
      }
    }
    try {
      final hex = await _native.invokeMethod<String>(
        'decryptBlobFile',
        {
          'inputPath': src.path,
          'outputPath': dst.path,
          'key': Uint8List.fromList(key),
          'expectedSha256Hex': expectedHex,
        },
      );
      if (hex == null || hex.isEmpty) return null;
      return _hexToBase64(hex);
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  static String _hexToBase64(String hex) {
    final bytes = Uint8List(hex.length ~/ 2);
    for (var i = 0; i < bytes.length; i++) {
      bytes[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return base64Encode(bytes);
  }

  static String _base64ToHex(String b64) {
    final bytes = base64Decode(b64);
    final sb = StringBuffer();
    for (final b in bytes) {
      sb.write(b.toRadixString(16).padLeft(2, '0'));
    }
    return sb.toString();
  }
}
