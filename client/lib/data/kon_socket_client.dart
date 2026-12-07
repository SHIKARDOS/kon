import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:web_socket_channel/io.dart';
import 'package:web_socket_channel/web_socket_channel.dart';

import '../domain/kon_message.dart';
import 'kon_protocol.dart';

/// Сетевой клиент KON — тонкая обёртка над `web_socket_channel`.
///
/// Держит канал `wss://…/ws/{мой KON-ID}`, отправляет зашифрованные пакеты и
/// автоматически подтверждает доставку `ack`. Офлайн-пакеты буферизуются
/// сервером в SQLite до ACK или TTL (7 дней).
class KonSocketClient {
  KonSocketClient({
    required this.myKonId,
    required this.myPublicKey,
    required this.proveAuth,
    required this.onPacket,
    this.onAck,
    this.onError,
    this.onClosed,
    Future<WebSocketChannel?> Function(Uri uri)? connectChannel,
  }) : _connectChannel = connectChannel;

  final String myKonId;

  /// Мой публичный ключ (base64url) — едет с каждым пакетом, чтобы новый
  /// собеседник мог нас проверить и завести контакт сам (см. KonProtocol).
  final String myPublicKey;

  /// ДОКАЗАТЬ ВЛАДЕНИЕ КЛЮЧОМ. Сервер при подключении присылает свой эфемерный
  /// X25519-ключ, а мы отвечаем публичным ключом и HMAC от общего секрета.
  /// Так подключиться «по чужому KON-ID» больше нельзя (03.12.2026).
  final Future<Map<String, String>> Function(List<int> srvPub) proveAuth;

  /// Пришло зашифрованное сообщение (расшифровку делает вызывающий).
  final FutureOr<void> Function(KonPacket packet) onPacket;

  /// Подтверждение релея для нашего исходящего msgId.
  final void Function(String msgId, String recipient)? onAck;

  /// Ожидающие подтверждения исходящие пакеты с ожидаемым получателем.
  final Map<String, ({String recipient, Completer<void> completer})>
      _ackWaiters = {};

  /// Ошибка канала — чтобы экран мог показать, что связи нет.
  final void Function(Object error)? onError;

  /// Соединение закрылось или оборвалось — вызывающий переподключится.
  final void Function()? onClosed;

  final Future<WebSocketChannel?> Function(Uri uri)? _connectChannel;

  WebSocketChannel? _channel;
  StreamSubscription<dynamic>? _sub;

  /// Очередь входящих пакетов: строго по одному, в порядке прихода.
  ///
  /// Раньше каждый пакет обрабатывался в своём `unawaited`, и куски одного
  /// файла шли параллельно: гонка за состояние ratchet и гонка при создании
  /// буфера файла теряли часть кусков — файлы «не приходили» (04.12.2026).
  Future<void> _ochered = Future.value();

  /// Ждём подтверждения авторизации, прежде чем слать пакеты.
  Completer<void> _avtorizaciya = Completer<void>();

  /// Токен для получения учётных данных TURN (выдаётся после авторизации).
  String? _token;
  String? get token => _token;

  /// СТУК СЕРДЦА. Сокет, который «на бумаге открыт», может быть давно мёртв:
  /// телефон переключился с Wi-Fi на мобильную сеть, а Android не сказал об
  /// этом приложению. Тогда `isOpen` врёт, звонок уходит в никуда, и человек
  /// видит гудки вместо ответа (нашёл 30.11.2026 на Honor: LTE, Wi-Fi выключен,
  /// релей считает устройство онлайн, пакеты до него не доходят).
  ///
  /// Поэтому раз в 20 секунд спрашиваем у релея `ping`; любой входящий байт
  /// считается ответом. Молчание дольше минуты — канал мёртв, закрываем его,
  /// и вызывающий переподключится сам.
  static const _shagStuka = Duration(seconds: 20);
  static const _predelMolchaniya = Duration(seconds: 55);
  Timer? _stuk;
  DateTime _poslednijOtklik = DateTime.now();

  /// Открыт ли канал (есть соединение и оно не закрыто).
  bool get isOpen => _channel != null && _channel!.closeCode == null;

  /// Открыть канал до сервера. [server] — корень, например
  /// `wss://kon.shikardos.net`; путь `/ws/{myKonId}` добавляется сам.
  /// Сколько ждём установления канала, прежде чем считать адрес мёртвым.
  /// 12 секунд: провайдер, который режет 443, обычно молчит — ждать дольше
  /// значит держать человека без связи.
  static const _ozhidanieKanala = Duration(seconds: 12);

  /// Адреса, куда пробуем достучаться, по порядку.
  ///
  /// Резервный вход — тот же узел и сертификат на порту 8443. Используется,
  /// если оператор режет DNS или соединение на основном порту.
  static List<Uri> _kandidaty(Uri uri) {
    final out = <Uri>[uri];
    if (uri.scheme == 'wss' && uri.port == 443) {
      out.add(uri.replace(port: 8443));
    }
    return out;
  }

  /// Запасные адреса релея. Хост один, IP известен нам заранее: если оператор
  /// режет DNS (03.12.2026 на телефоне имя перестало разрешаться), идём сюда.
  static const Map<String, List<String>> _zapasnyeIp = {
    'kon.shikardos.net': ['84.54.30.49'],
  };

  /// Открыть канал по имени. Не вышло — `null` (не бросаем: пробуем дальше).
  Future<WebSocketChannel?> _otkryt(Uri uri) async {
    debugPrint('KON сеть: пробую $uri');
    try {
      final ch = WebSocketChannel.connect(uri);
      await ch.ready.timeout(_ozhidanieKanala);
      debugPrint('KON сеть: открыто $uri');
      return ch;
    } catch (e) {
      debugPrint('KON сеть: не открылось $uri — ${e.runtimeType}');
      return null;
    }
  }

  /// Открыть канал, подключаясь к [ip], но с именем хоста из [uri] для TLS.
  ///
  /// Так обходится блокировка DNS: пакеты идут на IP, а SNI и Host остаются
  /// `kon.shikardos.net`, поэтому сертификат сходится, и релей нас не отличает
  /// от обычного захода по имени.
  Future<WebSocketChannel?> _otkrytPoIp(Uri uri, String ip) async {
    debugPrint('KON сеть: пробую по IP $ip:${uri.port} (имя ${uri.host})');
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
      await ch.ready.timeout(_ozhidanieKanala);
      debugPrint('KON сеть: открыто по IP $ip');
      return ch;
    } catch (e) {
      debugPrint('KON сеть: по IP $ip не вышло — ${e.runtimeType}');
      return null;
    }
  }

  Future<void> connect(Uri server) async {
    await disconnect();
    final uri = server.resolve('/ws/$myKonId');
    final host = uri.host;
    final ips = _zapasnyeIp[host] ?? const <String>[];
    WebSocketChannel? channel;

    if (_connectChannel != null) {
      channel = await _connectChannel(uri);
      if (channel == null) throw StateError('тестовый канал недоступен');
    }

    // 1) По имени: сначала 443, затем резервный 8443.
    if (_connectChannel == null) {
      for (final kandidat in _kandidaty(uri)) {
        final proba = await _otkryt(kandidat);
        if (proba != null) {
          channel = proba;
          break;
        }
      }
    }

    // 2) По запасному IP, если имя не разрешилось или сеть режет именно имя.
    //    Имя хоста сохраняется для TLS (SNI) и заголовка Host — сертификат
    //    сходится, обходится только блокировка DNS.
    if (channel == null && _connectChannel == null) {
      for (final ip in ips) {
        for (final port in const [443, 8443]) {
          final poIp = uri.replace(port: port);
          final proba = await _otkrytPoIp(poIp, ip);
          if (proba != null) {
            channel = proba;
            break;
          }
        }
        if (channel != null) break;
      }
    }

    if (channel == null) {
      debugPrint('KON сеть: релей недоступен ни по имени, ни по запасному IP');
      throw StateError('релей не отвечает: $host');
    }
    final kanal = channel;
    _channel = kanal;
    _poslednijOtklik = DateTime.now();
    _zavestiStuk();
    _avtorizaciya = Completer<void>();
    _sub = kanal.stream.listen(
      (data) {
        _poslednijOtklik = DateTime.now();
        if (data is! String) return;
        // Служебные кадры авторизации идут ДО обычных пакетов. Python-сервер
        // шлёт их с пробелом после двоеточия — учитываем оба варианта.
        if (data.startsWith('{"type":"auth') ||
            data.startsWith('{"type": "auth')) {
          unawaited(_obrabotatAvtorizaciyu(data, kanal));
          return;
        }
        // Relay ACKs are transport confirmations, distinct from our ACK of an
        // received packet. Only resolve sends after the relay confirms enqueue.
        try {
          final frame = jsonDecode(data) as Map<String, dynamic>;
          if (frame['type'] == 'send_ack') {
            final id = frame['msg_id'] as String? ?? frame['msgId'] as String?;
            final recipient = frame['to'] as String?;
            // ACK подтверждает адресата исходящего сообщения и не может
            // освободить waiter для другого получателя.
            if (id != null && recipient != null) {
              final pending = _ackWaiters[id];
              if (pending != null && pending.recipient == recipient) {
                _ackWaiters.remove(id);
                if (!pending.completer.isCompleted) {
                  pending.completer.complete();
                }
                onAck?.call(id, recipient);
              }
            }
            return;
          }
        } catch (_) {}
        final packet = KonProtocol.parsePacket(data);
        if (packet != null) {
          // Строго по одному: каждый следующий пакет ждёт, пока обработан
          // предыдущий. Это защищает ratchet и сборку файла от параллелизма.
          _ochered = _ochered.then((_) async {
            try {
              // Сначала локально обработать/сохранить зашифрованный пакет,
              // затем ACK. Иначе при падении приложения пакет потеряется.
              await onPacket(packet);
              kanal.sink.add(KonProtocol.encode(KonProtocol.ack(packet.msgId)));
            } catch (_) {
              // Не ACK при ошибке записи — сервер удержит пакет до TTL.
            }
          });
        }
      },
      onError: (Object e) {
        debugPrint('KON сеть: ошибка канала — $e');
        onError?.call(e);
        onClosed?.call();
      },
      onDone: () {
        debugPrint('KON сеть: канал закрыт сервером');
        onClosed?.call();
      },
    );
    // Ждём, пока сервер подтвердит, что мы владеем ключом. Без этого пакеты
    // слать нельзя: сервер закрывает соединение (03.12.2026).
    try {
      await _avtorizaciya.future.timeout(const Duration(seconds: 12));
    } catch (e) {
      debugPrint('KON сеть: авторизация не прошла — $e');
      await disconnect();
      throw StateError('релей не подтвердил ключ');
    }
  }

  /// Разбор служебных кадров авторизации.
  Future<void> _obrabotatAvtorizaciyu(
    String raw,
    WebSocketChannel kanal,
  ) async {
    try {
      final d = jsonDecode(raw) as Map<String, dynamic>;
      switch (d['type']) {
        case 'auth_need':
          final srv = base64Decode(d['srv'] as String);
          final otvet = await proveAuth(srv);
          kanal.sink.add(jsonEncode({
            'type': 'auth',
            'pk': otvet['pk'],
            'proof': otvet['proof'],
          }));
          break;
        case 'auth_ok':
          _token = d['token'] as String?;
          debugPrint('KON сеть: авторизация пройдена');
          if (!_avtorizaciya.isCompleted) _avtorizaciya.complete();
          break;
        case 'auth_fail':
          debugPrint('KON сеть: авторизация отклонена сервером');
          if (!_avtorizaciya.isCompleted) {
            _avtorizaciya.completeError(StateError('auth_fail'));
          }
          break;
      }
    } catch (e) {
      debugPrint('KON сеть: авторизация не собралась — $e');
      if (!_avtorizaciya.isCompleted) _avtorizaciya.completeError(e);
    }
  }

  /// Отправить зашифрованный пакет собеседнику. [msgId] — чтобы id пакета на
  /// сервере совпал с id записи в локальной истории.
  Future<void> send(String to, String payload,
      {bool ephemeral = false,
      bool zvonok = false,
      bool otmena = false,
      String? msgId}) async {
    final channel = _channel;
    if (channel == null) {
      // Не подтверждать вызов отправки, если канал уже закрыт. Вызывающий
      // outbox оставит пакет в очереди и повторит его после подключения.
      debugPrint(
          'KON сеть: пакет не отправлен — канала нет (msg=${msgId ?? '?'})');
      throw StateError('KON socket is not connected');
    }
    final id = msgId ?? newKonMsgId();
    if (_ackWaiters.containsKey(id)) {
      throw StateError('duplicate pending KON msg_id');
    }
    final waiter = Completer<void>();
    _ackWaiters[id] = (recipient: to, completer: waiter);
    channel.sink.add(
      KonProtocol.encode(
        KonProtocol.send(
          msgId: id,
          to: to,
          payload: payload,
          ephemeral: ephemeral,
          zvonok: zvonok,
          otmena: otmena,
          pk: myPublicKey,
        ),
      ),
    );
    try {
      await waiter.future.timeout(const Duration(seconds: 20));
    } finally {
      _ackWaiters.remove(id);
    }
  }

  /// Служебное сообщение как есть (без конверта): push-токен и подобное.
  void sendRaw(Map<String, dynamic> json) {
    final channel = _channel;
    if (channel == null) return;
    channel.sink.add(jsonEncode(json));
  }

  /// Стучать в релей и следить, отвечает ли он.
  void _zavestiStuk() {
    _stuk?.cancel();
    _stuk = Timer.periodic(_shagStuka, (_) {
      final channel = _channel;
      if (channel == null || channel.closeCode != null) return;
      if (DateTime.now().difference(_poslednijOtklik) > _predelMolchaniya) {
        // Молчит дольше минуты — канал мёртв, хоть и «открыт».
        _stuk?.cancel();
        _stuk = null;
        unawaited(disconnect());
        onClosed?.call();
        return;
      }
      try {
        channel.sink.add('{"type":"ping"}');
      } catch (_) {
        _stuk?.cancel();
        _stuk = null;
        onClosed?.call();
      }
    });
  }

  Future<void> disconnect() async {
    _stuk?.cancel();
    _stuk = null;
    await _sub?.cancel();
    _sub = null;
    final channel = _channel;
    _channel = null;
    for (final waiter in _ackWaiters.values) {
      if (!waiter.completer.isCompleted) {
        waiter.completer
            .completeError(StateError('socket disconnected before relay ACK'));
      }
    }
    _ackWaiters.clear();
    if (channel != null) {
      await channel.sink.close(1000, 'User closed KON');
    }
  }
}
