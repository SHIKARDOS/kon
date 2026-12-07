import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:convert/convert.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_webrtc/flutter_webrtc.dart';

/// Прямая передача файлов между устройствами (WebRTC DataChannel).
///
/// Через ретранслятор идут только крошечные сигнальные пакеты (SDP/ICE/отмена),
/// а сам файл — напрямую, чанками по 64 КБ, без загрузки в память целиком.
///
/// Целостность: обе стороны по ходу считают SHA-256 (стримингом, не держа
/// файл в памяти). Отправитель в конце шлёт контрольный кадр с хешем;
/// получатель сверяет — битый файл не принимается, а удаляется.
class KonP2P {
  KonP2P({
    required this.server,
    required this.otpravitSignal,
    required this.onProgress,
    required this.onGotovo,
    required this.onOtpravleno,
    required this.onOtmena,
    required this.onOshibka,
    this.authToken,
  });

  /// Узел релея — с него берём короткоживущие учётные данные TURN.
  final Uri server;

  /// Токен авторизации соединения: без него релей учётных данных TURN
  /// не выдаёт.
  final String? Function()? authToken;

  final Future<void> Function(String peerKonId, String json) otpravitSignal;

  /// [peredano]/[vsego] — байты. Дёргается у обоих (у отправителя и получателя).
  final void Function(String fid, int peredano, int vsego) onProgress;

  /// Получатель: файл принят и сверен.
  final void Function(
          String fid, String peerId, String path, String name, String mime)
      onGotovo;

  /// Отправитель: весь файл ушёл и хеш доставлен.
  final void Function(String fid, String peerId) onOtpravleno;

  /// Передачу отменили (своя кнопка или сигнал собеседника).
  final void Function(String fid) onOtmena;

  /// Обрыв, отказ или битый файл.
  final void Function(String fid, String oshibka) onOshibka;

  static const int chunkSize = 64 * 1024;
  static const int maxBufferedBytes = 2 * 1024 * 1024;

  RTCPeerConnection? _pc;
  RTCDataChannel? _kanal;
  String? _fid;
  String? _peerId;
  File? _ishodnyj;
  String? _imya;
  String? _mime;
  IOSink? _priem;
  File? _priemFajl;
  int _vsego = 0;
  int _prinyato = 0;

  bool _jaIniciator = false;
  bool _slatZapushchen = false;

  /// Пользователь/собеседник попросили остановиться — глушим отправку
  /// и не шлём лишних ошибок.
  bool _otmeneno = false;

  /// Передача дошла до конца (успех/отмена/ошибка) — защита от двойного
  /// срабатывания обработчиков закрытия канала.
  bool _zakonchen = false;

  /// Получатель ДОШЁЛ ДО КОНЦА (получил хеш) и сейчас дописывает файл.
  ///
  /// Отправитель закрывает канал сразу после хеша. Если получатель ещё не
  /// поставил `_zakonchen` (дописывает файл на диск), закрытие канала
  /// ошибочно срабатывало как «Соединение прервано» (нашёл 03.12.2026).
  bool _prinyatDoKonca = false;

  /// Отправитель уже передал хеш и ждёт, пока SCTP опустошит очередь.
  /// Закрытие канала в этой фазе проверит _dozhdatOtpravki.
  bool _ozhidaetsyaZavershenieOtpravki = false;
  bool _oshibkaUjeSoobshchena = false;

  String? _poluchenHash;
  Timer? _hashTimer;

  /// Кандидаты ICE, пришедшие РАНЬШЕ описания сессии — как в звонках: если
  /// добавить их до setRemoteDescription, они теряются, и передача не
  /// собирается (нашёл 03.12.2026). Копим и отдаём после описания.
  final List<RTCIceCandidate> _zhdutIce = [];
  bool _opisanieEst = false;

  /// Register an outgoing transfer before its encrypted offer is sent.
  void registrirovat({
    required String fid,
    required String peerId,
    required File file,
    required String name,
    required String mime,
  }) {
    _sbrosSostoyaniya();
    _fid = fid;
    _peerId = peerId;
    _ishodnyj = file;
    _imya = name;
    _mime = mime;
  }

  /// Start direct negotiation after the peer has accepted the media offer.
  Future<bool> nachatOtpravku(
      {required String fid, required String peerId}) async {
    if (_fid != fid || _ishodnyj == null) return false;
    _peerId = peerId;
    try {
      await _init(true);
      final offer = await _pc!.createOffer();
      await _pc!.setLocalDescription(offer);
      await otpravitSignal(
          peerId,
          jsonEncode({
            'p2p': 'sdp',
            'fid': fid,
            'sdp': offer.sdp,
            'type': offer.type,
          }));
      return true;
    } catch (_) {
      return false;
    }
  }

  Future<bool> waitForChannelOpen(Duration timeout) async {
    if (_kanal?.state == RTCDataChannelState.RTCDataChannelOpen) return true;
    final c = Completer<bool>();
    _onChannelOpen = c;
    try {
      return await c.future.timeout(timeout, onTimeout: () => false);
    } finally {
      if (identical(_onChannelOpen, c)) _onChannelOpen = null;
    }
  }

  Completer<bool>? _onChannelOpen;

  /// Получатель: согласился — открываем канал и просим отправителя начать.
  Future<void> prinyat({
    required String fid,
    required String peerId,
    required String name,
    required String mime,
    required Directory dir,
    required int size,
  }) async {
    _sbrosSostoyaniya();
    _fid = fid;
    _peerId = peerId;
    _imya = name;
    _mime = mime;
    _vsego = size;
    _prinyato = 0;
    _priemFajl = File('${dir.path}/$name');
    _priem = _priemFajl!.openWrite();
    await _init(false);
    await otpravitSignal(peerId, jsonEncode({'p2p': 'accept', 'fid': fid}));
  }

  /// Получатель: отказался.
  Future<void> otklonit({required String fid, required String peerId}) async {
    await otpravitSignal(peerId, jsonEncode({'p2p': 'reject', 'fid': fid}));
    await dispose();
  }

  /// Своя кнопка «Отменить» — у любого из двух.
  Future<void> otmenit({required String fid}) async {
    if (_zakonchen || _fid != fid) return;
    _otmeneno = true;
    _zakonchen = true;
    final peer = _peerId;
    try {
      if (peer != null && peer.isNotEmpty) {
        await otpravitSignal(peer, jsonEncode({'p2p': 'cancel', 'fid': fid}));
      }
    } catch (_) {}
    await dispose();
    onOtmena(fid);
  }

  /// Отказаться от передачи БЕЗ сигнала и БЕЗ колбэков — для бесшовного отката
  /// на blob. Гасим своё состояние, не трогая карточку прогресса (её поведёт
  /// blob-рабочий). Используется, пока предложение ещё не принято собеседником.
  Future<void> otkazatsya({required String fid}) async {
    if (_fid != fid) return;
    _otmeneno = true;
    _zakonchen = true;
    await dispose();
  }

  /// Сигнальные пакеты от собеседника.
  Future<void> signal(String peerId, Map<String, dynamic> d) async {
    final tip = d['p2p'] as String?;
    if (tip == null) return;
    if (tip == 'accept') {
      if (_ishodnyj == null || _fid != d['fid']) {
        return;
      }
      await nachatOtpravku(fid: _fid!, peerId: peerId);
    } else if (tip == 'reject') {
      final waiter = _onChannelOpen;
      if (waiter != null && !waiter.isCompleted) waiter.complete(false);
      if (_fid != d['fid']) return;
      _otmeneno = true;
      _zakonchen = true;
      final fid = _fid!;
      await dispose();
      onOtmena(fid);
    } else if (tip == 'cancel') {
      final fid = d['fid'] as String? ?? '';
      if (_fid == null) {
        // Свою передачу ещё не начали (висела карточка предложения) — убрать её.
        onOtmena(fid);
        return;
      }
      if (_fid != fid || _zakonchen) return;
      _otmeneno = true;
      _zakonchen = true;
      final moj = _fid!;
      await dispose();
      onOtmena(moj);
    } else if (tip == 'sdp') {
      final desc =
          RTCSessionDescription(d['sdp'] as String?, d['type'] as String?);
      await _pc?.setRemoteDescription(desc);
      // Теперь кандидаты можно принимать: отдаём те, что пришли раньше.
      _opisanieEst = true;
      for (final k in _zhdutIce) {
        await _pc?.addCandidate(k);
      }
      _zhdutIce.clear();
      if (desc.type == 'offer') {
        final answer = await _pc!.createAnswer();
        await _pc!.setLocalDescription(answer);
        await otpravitSignal(
          peerId,
          jsonEncode({
            'p2p': 'sdp',
            'fid': _fid,
            'sdp': answer.sdp,
            'type': answer.type
          }),
        );
      }
    } else if (tip == 'ice') {
      final kand = RTCIceCandidate(
        d['candidate'] as String?,
        d['sdpMid'] as String?,
        d['sdpMLineIndex'] as int?,
      );
      if (_opisanieEst) {
        await _pc?.addCandidate(kand);
      } else {
        _zhdutIce.add(kand);
      }
    }
  }

  Future<void> _init(bool initiator) async {
    _jaIniciator = initiator;
    _opisanieEst = false;
    _zhdutIce.clear();
    _pc = await createPeerConnection({
      'iceServers': await _iceServers(),
      'sdpSemantics': 'unified-plan',
    }, {
      'mandatory': {},
      'optional': []
    });
    _pc!.onIceCandidate = (c) {
      if (c.candidate == null) return;
      unawaited(
        otpravitSignal(
          _peerId ?? '',
          jsonEncode({
            'p2p': 'ice',
            'fid': _fid,
            'candidate': c.candidate,
            'sdpMid': c.sdpMid,
            'sdpMLineIndex': c.sdpMLineIndex,
          }),
        ),
      );
    };
    if (initiator) {
      _kanal = await _pc!.createDataChannel(
          'kon_stream', RTCDataChannelInit()..ordered = true);
      _nastrojKanal(_kanal!);
    } else {
      _pc!.onDataChannel = (ch) {
        _nastrojKanal(ch);
        _prijm(ch);
      };
    }
  }

  /// STUN (публичный) + НАШ TURN из релея. TURN обязателен: за мобильным
  /// оператором строгий NAT, прямой путь не собирается, и передача виснет.
  Future<List<Map<String, dynamic>>> _iceServers() async {
    final servers = <Map<String, dynamic>>[
      {'urls': 'stun:stun.l.google.com:19302'},
    ];
    try {
      final client = HttpClient();
      try {
        final tok = authToken?.call();
        final adres = tok == null || tok.isEmpty
            ? 'https://${server.host}/turn'
            : 'https://${server.host}/turn?token=${Uri.encodeQueryComponent(tok)}';
        final req = await client
            .getUrl(Uri.parse(adres))
            .timeout(const Duration(seconds: 8));
        final resp = await req.close();
        final telo = await resp.transform(utf8.decoder).join();
        final d = jsonDecode(telo) as Map<String, dynamic>;
        if (d['enabled'] == true) {
          for (final uri in (d['uris'] as List)) {
            servers.add({
              'urls': uri,
              'username': d['username'],
              'credential': d['password'],
            });
          }
        }
      } finally {
        client.close();
      }
    } catch (_) {
      // TURN не взяли — остаёмся на STUN, где-нибудь прямая дорога да пройдёт.
    }
    return servers;
  }

  void _nastrojKanal(RTCDataChannel ch) {
    _kanal = ch;
    ch.onDataChannelState = (st) {
      debugPrint('KON p2p: состояние канала $st');
      if (st == RTCDataChannelState.RTCDataChannelOpen) {
        final waiter = _onChannelOpen;
        if (waiter != null && !waiter.isCompleted) waiter.complete(true);
        if (_jaIniciator && !_slatZapushchen) {
          _slatZapushchen = true;
          unawaited(_slat());
        }
      } else if (st == RTCDataChannelState.RTCDataChannelClosing ||
          st == RTCDataChannelState.RTCDataChannelClosed) {
        _priZakrytii();
      }
    };
  }

  /// Канал закрылся сам (не нашим `dispose`) — связь оборвалась.
  void _priZakrytii() {
    if (_zakonchen || _otmeneno || _prinyatDoKonca || _fid == null) return;
    // На исходящем канале до отправки хеша любое закрытие — обрыв.
    // Во время drain закрытие ещё может быть штатным; его решает _dozhdatOtpravki.
    if (_jaIniciator && _slatZapushchen) {
      if (_ozhidaetsyaZavershenieOtpravki) {
        // Штатный close после drain: получатель уже получил hash, мы его
        // дождались по bufferedAmount; фиксируем успешный итог только здесь.
        _zakonchen = true;
        final fid = _fid!;
        onOtpravleno(fid, _peerId ?? '');
        unawaited(dispose());
        return;
      }
      _zakonchen = true;
      _oshibkaUjeSoobshchena = true;
      final fid = _fid!;
      debugPrint('KON p2p: исходящий канал закрылся до завершения (fid=$fid)');
      onOshibka(fid, 'Соединение прервано');
      return;
    }
    _zakonchen = true;
    final fid = _fid!;
    debugPrint('KON p2p: канал закрылся сам — связь оборвалась (fid=$fid)');
    unawaited(dispose());
    onOshibka(fid, 'Соединение прервано');
  }

  void _sbrosSostoyaniya() {
    _otmeneno = false;
    _zakonchen = false;
    _oshibkaUjeSoobshchena = false;
    _prinyatDoKonca = false;
    _ozhidaetsyaZavershenieOtpravki = false;
    _jaIniciator = false;
    _slatZapushchen = false;
    _vsego = 0;
    _prinyato = 0;
    _poluchenHash = null;
    _hashTimer?.cancel();
    _hashTimer = null;
  }

  Future<void> _slat() async {
    final f = _ishodnyj;
    final ch = _kanal;
    final fid = _fid;
    if (f == null || ch == null || fid == null) return;
    final acc = AccumulatorSink<Digest>();
    final sha = sha256.startChunkedConversion(acc);
    var shaZakryt = false;
    try {
      debugPrint(
          'KON p2p: начинаю отправку «${f.path}» (${await f.length()} Б)');
      final vsego = await f.length();
      var peredano = 0;
      await for (final kusok in f.openRead()) {
        if (_otmeneno) return;
        sha.add(kusok);
        var i = 0;
        while (i < kusok.length) {
          if (_otmeneno) return;
          if (_zakonchen) throw StateError('Передача уже завершена с ошибкой');
          while ((ch.bufferedAmount ?? 0) > maxBufferedBytes) {
            if (_otmeneno) return;
            if (_zakonchen ||
                ch.state != RTCDataChannelState.RTCDataChannelOpen) {
              throw StateError('DataChannel закрыт во время отправки');
            }
            await Future<void>.delayed(const Duration(milliseconds: 10));
          }
          final end =
              (i + chunkSize < kusok.length) ? i + chunkSize : kusok.length;
          final sl = Uint8List.fromList(kusok.sublist(i, end));
          await ch.send(RTCDataChannelMessage.fromBinary(sl));
          peredano += sl.length;
          i = end;
          onProgress(fid, peredano, vsego);
        }
      }
      sha.close();
      shaZakryt = true;
      if (_otmeneno) return;
      final hex = acc.events.single.toString();
      // Контрольный кадр с хешем — текстом, после всех данных.
      await ch.send(
          RTCDataChannelMessage(jsonEncode({'k': 'kon_hash', 'sha256': hex})));
      if (_otmeneno) return;
      // ДОЖДАТЬСЯ ОЧЕРЕДИ. Закрывать канал сразу нельзя: часть данных (и сам
      // хеш) ещё лежит в буфере SCTP, а close() её обрезает — получатель не
      // собирает файл и пишет «связь оборвалась» (нашёл 03.12.2026).
      _ozhidaetsyaZavershenieOtpravki = true;
      await _dozhdatOtpravki(ch);
      _ozhidaetsyaZavershenieOtpravki = false;
      if (_otmeneno) return;
      _zakonchen = true;
      onOtpravleno(fid, _peerId ?? '');
      await dispose();
    } catch (e) {
      _ozhidaetsyaZavershenieOtpravki = false;
      if (_otmeneno || _zakonchen) {
        if (_oshibkaUjeSoobshchena) await dispose();
        return;
      }
      _zakonchen = true;
      debugPrint('KON p2p: ОШИБКА отправки — $e');
      if (!shaZakryt) {
        try {
          sha.close();
        } catch (_) {}
      }
      onOshibka(
        fid,
        e is TimeoutException || e is StateError
            ? 'Соединение прервано'
            : 'Ошибка передачи: $e',
      );
      await dispose();
    }
  }

  /// Дождаться, пока SCTP реально отдаст очередь в сеть, прежде чем закрывать
  /// канал. Иначе хвост (последние куски и хеш) обрезается закрытием.
  Future<void> _dozhdatOtpravki(RTCDataChannel ch) async {
    final nachalo = DateTime.now();
    while (true) {
      if (_otmeneno) return;
      if (_zakonchen) return;
      final state = ch.state;
      if (state == RTCDataChannelState.RTCDataChannelClosing ||
          state == RTCDataChannelState.RTCDataChannelClosed) {
        throw StateError('DataChannel закрыт до опустошения очереди');
      }
      if ((ch.bufferedAmount ?? 0) <= 0) break;
      if (DateTime.now().difference(nachalo).inMilliseconds >= 15000) {
        throw TimeoutException('Очередь DataChannel не опустела за 15 секунд');
      }
      await Future<void>.delayed(const Duration(milliseconds: 25));
    }
    // Дать сети доставить последние кадры; во время паузы связь ещё может
    // оборваться, поэтому непосредственно перед успехом проверяем состояние.
    await Future<void>.delayed(const Duration(milliseconds: 500));
    final finalState = ch.state;
    if (_otmeneno ||
        _zakonchen ||
        finalState == RTCDataChannelState.RTCDataChannelClosing ||
        finalState == RTCDataChannelState.RTCDataChannelClosed) {
      throw StateError('DataChannel закрыт до завершения отправки');
    }
    if ((ch.bufferedAmount ?? 0) > 0) {
      throw StateError('В очереди DataChannel остались данные');
    }
  }

  void _prijm(RTCDataChannel ch) {
    final fid = _fid ?? '';
    final acc = AccumulatorSink<Digest>();
    final sha = sha256.startChunkedConversion(acc);
    ch.onMessage = (msg) async {
      if (_otmeneno || _zakonchen) return;
      if (msg.isBinary) {
        if (_priem == null) return;
        final b = msg.binary;
        sha.add(b);
        _priem!.add(b);
        _prinyato += b.length;
        onProgress(fid, _prinyato, _vsego);
        // Все байты пришли, а хеша ещё нет (старый собеседник не шлёт) —
        // не висим вечно, принимаем как есть через пару секунд.
        if (_vsego > 0 &&
            _prinyato >= _vsego &&
            _poluchenHash == null &&
            _hashTimer == null) {
          _hashTimer = Timer(const Duration(seconds: 5), () {
            unawaited(_zakonchitPriem(fid, acc, sha, bezProverki: true));
          });
        }
      } else {
        try {
          final d = jsonDecode(msg.text) as Map<String, dynamic>;
          if (d['k'] == 'kon_hash') {
            _poluchenHash = d['sha256'] as String? ?? '';
            await _zakonchitPriem(fid, acc, sha);
          }
        } catch (_) {}
      }
    };
  }

  Future<void> _zakonchitPriem(
    String fid,
    AccumulatorSink<Digest> acc,
    ByteConversionSink sha, {
    bool bezProverki = false,
  }) async {
    if (_zakonchen || _otmeneno) return;
    // ДОШЛИ: хеш получен, передача логически завершена. Закрытие канала
    // отправителем больше не считается «обрывом».
    _prinyatDoKonca = true;
    _zakonchen = true;
    _hashTimer?.cancel();
    _hashTimer = null;
    try {
      await _priem?.flush();
      await _priem?.close();
      _priem = null;
      try {
        sha.close();
      } catch (_) {}
      if (!bezProverki) {
        final mojHash = acc.events.isEmpty ? '' : acc.events.single.toString();
        final nuzhnyj = _poluchenHash ?? '';
        if (nuzhnyj.isNotEmpty && mojHash.isNotEmpty && mojHash != nuzhnyj) {
          _zakonchen = true;
          try {
            await _priemFajl?.delete();
          } catch (_) {}
          onOshibka(fid, 'Файл повреждён при передаче');
          await dispose();
          return;
        }
      }
      _zakonchen = true;
      onGotovo(
          fid, _peerId ?? '', _priemFajl?.path ?? '', _imya ?? '', _mime ?? '');
      await dispose();
    } catch (e) {
      if (_otmeneno) return;
      _zakonchen = true;
      onOshibka(fid, 'Ошибка приёма: $e');
      await dispose();
    }
  }

  Future<void> dispose() async {
    _hashTimer?.cancel();
    _hashTimer = null;
    try {
      await _priem?.close();
    } catch (_) {}
    _priem = null;
    try {
      await _kanal?.close();
    } catch (_) {}
    try {
      await _pc?.close();
    } catch (_) {}
    _kanal = null;
    _pc = null;
    _ishodnyj = null;
    _priemFajl = null;
    _fid = null;
    _peerId = null;
    _imya = null;
    _mime = null;
    _poluchenHash = null;
  }
}
