import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_webrtc/flutter_webrtc.dart';

enum KonCallState { idle, calling, ringing, connecting, connected }

/// Живой звонок SHALASH (Этап 1 — только звук) поверх того же WebRTC, что и файлы.
///
/// Сигналинг (call_invite/accept/reject/hangup/sdp/ice) идёт через уже
/// зашифрованный релей — сервер не видит ни SDP, ни ICE. Сам звук идёт
/// напрямую P2P (DTLS-SRTP) или через coturn, если P2P не поднялся.
class KonCallManager extends ChangeNotifier {
  KonCallManager({
    required this.otpravitSignal,
    this.onItogi,
    this.skryvatIp,
    this.authToken,
    DateTime Function()? now,
  }) : _now = now ?? DateTime.now;

  /// Токен авторизации соединения: без него релей учётных данных TURN
  /// не выдаёт (открытый /turn закрыт 03.12.2026).
  final String? Function()? authToken;

  final DateTime Function() _now;
  int get _nowMillis => _now().millisecondsSinceEpoch;

  /// Скрывать ли домашний адрес в звонках (настройка). Читается в момент
  /// звонка: по умолчанию напрямую (быстро), по желанию — только через сервер.
  final bool Function()? skryvatIp;

  /// Отправить сигнальный пакет собеседнику (шифруется вызывающим).
  final Future<void> Function(String peerId, String json) otpravitSignal;

  /// Итог звонка для истории: кто звонил и сколько длился разговор.
  final void Function(String peerId, bool jaZvonil, int sek)? onItogi;

  static const _stun = {'urls': 'stun:stun.l.google.com:19302'};

  /// Откуда брать временные учётные данные TURN (см. `GET /turn` на релее).
  static const _turnUrl = 'https://kon.shikardos.net/turn';

  /// Список ICE-серверов и когда он взят: логин TURN живёт час, берём заново
  /// раз в полчаса.
  List<Map<String, dynamic>>? _ice;
  DateTime? _iceVzyat;

  bool get estTurn => (_ice?.length ?? 0) > 1;

  /// Заранее взять ICE-серверы — чтобы в момент звонка не ждать сеть.
  Future<void> podgotovitIce() async {
    await _iceServers();
  }

  /// STUN всегда, TURN — если релей выдал учётные данные.
  ///
  /// Зачем TURN: напрямую (P2P) звонок проходит не у всех — мешает строгий
  /// NAT, мобильный оператор, корпоративная сеть. Тогда звук идёт через наш
  /// coturn, и звонок всё равно поднимается. Секрет coturn в приложении не
  /// лежит: релей выдаёт короткоживущий логин, который coturn сам проверяет.
  Future<List<Map<String, dynamic>>> _iceServers() async {
    final est = _ice;
    if (est != null) {
      // Свежий список отдаём сразу. Устаревший — тоже сразу (звонок не должен
      // ждать сеть), а обновляем в фоне: логин живёт час, полчаса просрочки не
      // беда, следующий звонок уже возьмёт новый.
      final svezhi = _iceVzyat;
      if (svezhi == null || DateTime.now().difference(svezhi).inMinutes >= 30) {
        unawaited(_vzyatIce());
      }
      return est;
    }
    return _vzyatIce();
  }

  Future<List<Map<String, dynamic>>> _vzyatIce() async {
    final servers = <Map<String, dynamic>>[_stun];
    HttpClient? klient;
    try {
      klient = HttpClient()..connectionTimeout = const Duration(seconds: 4);
      final tok = authToken?.call();
      final adres = tok == null || tok.isEmpty
          ? _turnUrl
          : '$_turnUrl?token=${Uri.encodeQueryComponent(tok)}';
      final zapros = await klient.getUrl(Uri.parse(adres)).timeout(const Duration(seconds: 4));
      final otvet = await zapros.close().timeout(const Duration(seconds: 4));
      final telo = await otvet.transform(utf8.decoder).join().timeout(const Duration(seconds: 4));
      final d = jsonDecode(telo) as Map<String, dynamic>;
      if (d['enabled'] == true) {
        final uris = (d['uris'] as List).cast<String>();
        servers.add({
          'urls': uris,
          'username': d['username'],
          'credential': d['password'],
        });
        debugPrint('KON turn: взял ${uris.length} адреса, срока ${d['ttl']} с');
      }
    } catch (e) {
      debugPrint('KON turn: не взял ($e) — остаёмся на STUN');
    } finally {
      klient?.close(force: true);
    }
    _ice = servers;
    _iceVzyat = DateTime.now();
    return servers;
  }

  /// Сколько ждём ответа и сколько звоним сами.
  ///
  /// Сигналы звонка короткоживущие и в буфер не кладутся — значит, «сбросил»
  /// от собеседника может не дойти вовсе (он был оффлайн, сеть пропала).
  /// Без своего срока экран звонка висел бы вечно с неактивным вызовом, а
  /// следующий вызов отбивался бы как «занято» (Юрий, 30.11.2026).
  static const predel = Duration(seconds: 45);

  RTCPeerConnection? _pc;
  MediaStream? _local;
  String? _peerId;
  bool _jaZvonil = false;

  /// Когда начался этот вызов: от него считается [predel].
  DateTime? _nachalo;
  Timer? _tajmer;
  static const mediaSetupTimeout = Duration(seconds: 45);

  /// Повтор приглашения, пока ждём ответа.
  ///
  /// Зачем: приглашение короткоживущее — релей его не буферизует. Если у
  /// собеседника приложение было закрыто, звук звонка поднимает push, но
  /// сигнал к этому времени уже потерян, и человек видел звонок без
  /// возможности ответить (Юрий, 01.12.2026). Повторяем приглашение, пока
  /// звоним: как только приложение собеседника поднялось, оно его получит.
  Timer? _povtor;

  KonCallState state = KonCallState.idle;
  String? peerId;
  String peerName = '';
  bool isVideo = false;
  bool muted = false;
  bool speaker = false;
  DateTime? connectedAt;
  MediaStream? remote;
  String? error;

  bool get active =>
      state == KonCallState.calling ||
      state == KonCallState.ringing ||
      state == KonCallState.connecting ||
      state == KonCallState.connected;

  void _emit() => notifyListeners();

  /// Исходящий звонок. Состояние «звоним» выставляется сразу (до микрофона),
  /// чтобы экран успел открыться.
  Future<void> start({required String peerId, required String peerName}) async {
    if (active) return;
    _jaZvonil = true;
    this.peerId = peerId;
    this.peerName = peerName;
    _peerId = peerId;
    isVideo = false;
    muted = false;
    speaker = false;
    connectedAt = null;
    error = null;
    state = KonCallState.calling;
    _emit();
    _zavestiSrok();
    try {
      await _localMedia();
      await _pcInit();
      if (!active) return;
      await otpravitSignal(peerId, jsonEncode({'p2p': 'call_invite', 'is_video': false}));
      _zapustitPovtor(peerId);
    } catch (e, st) {
      // Без этой строки на Windows причина вызова пропадала вместе с окном:
      // человек видел, что звонок «не пошёл», и не знал почему (30.11.2026).
      debugPrint('KON call: начать не удалось — $e');
      debugPrint('$st');
      error = 'Не удалось начать звонок: $e';
      await _zavershit();
    }
  }

  /// Принять входящий звонок.
  Future<void> prinyat() async {
    if (state != KonCallState.ringing || _peerId == null) return;
    try {
      await _localMedia();
      await _pcInit();
      if (state != KonCallState.ringing) return;
      state = KonCallState.connecting;
      _emit();
      _startMediaSetupTimer();
      _ostanovitPovtor();
      await otpravitSignal(_peerId!, jsonEncode({'p2p': 'call_accept'}));
      // Ждём описание сессии и повторяем «принял», пока оно не придёт.
      _zhdat('call_sdp', jsonEncode({'p2p': 'call_accept'}));
    } catch (e) {
      error = 'Не удалось ответить: $e';
      await otklonit();
    }
  }

  /// Отклонить входящий.
  Future<void> otklonit() async {
    final p = _peerId;
    if (p != null) {
      try {
        await otpravitSignal(p, jsonEncode({'p2p': 'call_reject'}));
      } catch (_) {}
    }
    await _zavershit();
  }

  /// Положить трубку (или отменить исходящий).
  Future<void> polozhit() async {
    final p = _peerId;
    if (p != null && active) {
      try {
        await otpravitSignal(p, jsonEncode({'p2p': 'call_hangup'}));
      } catch (_) {}
    }
    await _zavershit();
  }

  void pereklMute() {
    muted = !muted;
    final l = _local;
    if (l != null) {
      for (final t in l.getAudioTracks()) {
        t.enabled = !muted;
      }
    }
    _emit();
  }

  Future<void> pereklDinamik() async {
    speaker = !speaker;
    try {
      await Helper.setSpeakerphoneOn(speaker);
    } catch (_) {}
    _emit();
  }

  /// Сигнальные пакеты звонка от собеседника.
  ///
  /// [imya] — имя для экрана входящего. По релею оно не ходит (слепой ящик),
  /// берётся из нашей же записной книжки.
  Future<void> signal(String peerId, Map<String, dynamic> d, {String? imya}) async {
    // СТАРЫЙ СИГНАЛ ИЗ ОЧЕРЕДИ RELAY НЕ ДОЛЖЕН УПРАВЛЯТЬ НОВЫМ ЗВОНКОМ.
    // «Отбой» прошлого вызова, пролежавший в буфере, гасил живой входящий
    // ровно в момент, когда приложение подключалось (Юрий, 04.12.2026).
    // Свежие сигналы идут секундами — 60 секунд с запасом.
    final tip = d['p2p'] as String?;
    const callSignals = <String>{
      'call_invite', 'call_accept', 'call_reject', 'call_busy',
      'call_hangup', 'call_sdp', 'call_ice',
    };
    if (callSignals.contains(tip)) {
      final rawTimestamp = d['t'];
      final timestamp = rawTimestamp is int ? rawTimestamp : 0;
      final now = _nowMillis;
      if (timestamp <= 0 || timestamp > now + 30000 || now - timestamp > 60000) {
        debugPrint('KON call: неверная или устаревшая метка сигнала $tip пропущена');
        return;
      }
    }
    switch (tip) {
      case 'call_invite':
        if (active && this.peerId == peerId) {
          // Это повтор нашего же приглашения (звонящий повторяет, пока ждёт
          // ответа). Сбрасывать и заново поднимать экран нельзя — звонок
          // оборвался бы на полуслове.
          return;
        }
        if (active) {
          // Прошлый звонок мог «залипнуть» (соединение оборвалось, hangup не
          // дошёл) — сбрасываем его, иначе все новые вызовы отбиваются как
          // «занято» и звонки перестают приходить вовсе.
          await _zavershit();
        }
        this.peerId = peerId;
        _peerId = peerId;
        if (imya != null && imya.isNotEmpty) peerName = imya;
        _jaZvonil = false;
        isVideo = d['is_video'] == true;
        muted = false;
        speaker = false;
        connectedAt = null;
        error = null;
        state = KonCallState.ringing;
        _emit();
        _zavestiSrok();
        break;

      case 'call_accept':
        final pc = _pc;
        if (pc == null) return;
        final offer = await pc.createOffer();
        await pc.setLocalDescription(offer);
        state = KonCallState.connecting;
        _emit();
        _startMediaSetupTimer();
        _ostanovitPovtor();
        final offerJson =
            jsonEncode({'p2p': 'call_sdp', 'sdp': offer.sdp, 'type': offer.type});
        await otpravitSignal(peerId, offerJson);
        // Ответ может потеряться — повторяем предложение, пока не придёт.
        _zhdat('call_sdp', offerJson);
        break;

      case 'call_sdp':
        if (!active || _pc == null) return;
        _signalPrishyol();
        final desc = RTCSessionDescription(d['sdp'] as String?, d['type'] as String?);
        final pc = _pc!;
        await pc.setRemoteDescription(desc);
        if (!active || !identical(_pc, pc)) return;
        // Теперь кандидаты можно принимать: отдаём те, что пришли раньше.
        _opisanieEst = true;
        for (final kand in _zhdutKandidaty) {
          await _pc?.addCandidate(kand);
        }
        if (_zhdutKandidaty.isNotEmpty) {
          debugPrint('KON call: отдал отложенных кандидатов — ${_zhdutKandidaty.length}');
        }
        _zhdutKandidaty.clear();
        if (desc.type == 'offer') {
          final answer = await _pc!.createAnswer();
          await _pc!.setLocalDescription(answer);
          await otpravitSignal(
            peerId,
            jsonEncode({'p2p': 'call_sdp', 'sdp': answer.sdp, 'type': answer.type}),
          );
        }
        if (state == KonCallState.calling || state == KonCallState.ringing) {
          state = KonCallState.connecting;
          _emit();
          _startMediaSetupTimer();
        }
        _ostanovitPovtor();
        break;

      case 'call_ice':
        if (!active || _pc == null) return;
        final kand = RTCIceCandidate(
          d['candidate'] as String?,
          d['sdpMid'] as String?,
          d['sdpMLineIndex'] as int?,
        );
        if (_opisanieEst) {
          await _pc?.addCandidate(kand);
        } else {
          // Описание сессии ещё не пришло — кандидат некуда добавить.
          // Держим до первого call_sdp, иначе соединение не соберётся.
          _zhdutKandidaty.add(kand);
          debugPrint('KON call: кандидат отложен до описания сессии');
        }
        break;

      case 'call_reject':
        error = 'Звонок отклонён';
        await _zavershit();
        break;

      case 'call_busy':
        error = 'Собеседник занят';
        await _zavershit();
        break;

      case 'call_hangup':
        await _zavershit();
        break;
    }
  }

  /// Повторять приглашение, пока ждём ответа (см. [_povtor]).
  void _zapustitPovtor(String peerId) {
    _povtor?.cancel();
    _povtor = Timer.periodic(const Duration(seconds: 4), (t) {
      if (state != KonCallState.calling) {
        t.cancel();
        _povtor = null;
        return;
      }
      unawaited(otpravitSignal(peerId, jsonEncode({'p2p': 'call_invite', 'is_video': false})));
    });
  }

  /// НАДЁЖНОСТЬ РУКОПОЖАТИЯ ЗВОНКА.
  ///
  /// Звонок держится всего на двух пакетах: «принял» и «описание сессии».
  /// Потерялся один — трубка поднята, а звука нет, и в чате пустой квадрат
  /// (Юрий, 03.12.2026). Поэтому повторяем сигнал каждые 2 секунды, пока не
  /// придёт ответ, максимум 6 раз. Лишний повтор безвреден: вторая сторона
  /// применит его к тому же соединению.
  Timer? _povtorSignala;
  String? _zhdemSignal;

  void _zhdat(String chemu, String json) {
    _povtorSignala?.cancel();
    _zhdemSignal = chemu;
    var ostalos = 6;
    _povtorSignala = Timer.periodic(const Duration(seconds: 2), (t) async {
      final p = _peerId;
      if (_zhdemSignal != chemu || p == null || ostalos-- <= 0) {
        t.cancel();
        _povtorSignala = null;
        return;
      }
      debugPrint('KON call: повтор сигнала $chemu (осталось $ostalos)');
      try {
        await otpravitSignal(p, json);
      } catch (_) {}
    });
  }

  void _signalPrishyol() {
    _zhdemSignal = null;
    _povtorSignala?.cancel();
    _povtorSignala = null;
  }

  void _ostanovitPovtor() {
    _povtor?.cancel();
    _povtor = null;
  }

  /// Завести срок вызова: через [predel] неотвеченный звонок гаснет сам.
  void _zavestiSrok() {
    _nachalo = _now();
    _tajmer?.cancel();
    _tajmer = Timer(predel, proveritZastoyal);
  }

  void _startMediaSetupTimer() {
    _tajmer?.cancel();
    _nachalo = _now();
    _tajmer = Timer(mediaSetupTimeout, proveritZastoyal);
  }

  void _snyatSrok() {
    _tajmer?.cancel();
    _tajmer = null;
    _nachalo = null;
  }

  /// Погасить вызов, который давно не отвечен.
  ///
  /// Зовётся своим сроком и при возврате в приложение: если «сбросил» от
  /// собеседника не дошёл, экран звонка иначе остаётся навсегда.
  void proveritZastoyal() {
    if (state != KonCallState.calling &&
        state != KonCallState.ringing &&
        state != KonCallState.connecting) {
      _snyatSrok();
      return;
    }
    final s = _nachalo;
    if (s == null) return;
    if (_now().difference(s) < predel) return;
    error = state == KonCallState.ringing ? 'Пропущенный звонок' : 'Звонок не состоялся';
    unawaited(_zavershit());
  }

  Future<void> _localMedia() async {
    // РЕЖИМ СВЯЗИ ANDROID (tgcalls-подход, 03.12.2026).
    //
    // Без него WebRTC работает в режиме «медиа»: Android не считает это
    // разговором, аппаратное эхоподавление и маршрутизация на наушники
    // работают наполовину. С пресетом communication система переводит звук
    // в MODE_IN_COMMUNICATION, берёт голосовой поток и аудиофокус — эхо и
    // гул уходят, а звук сам идёт в наушники или на динамик.
    if (Platform.isAndroid) {
      try {
        // ТЕЛЕФОННЫЙ РЕЖИМ, А НЕ ПРОСТО «СВЯЗЬ».
        //
        // Проверено на живом звонке 03.12.2026: в режиме связи в аудиотракте
        // не было ни одной цепочки эффектов («0 Effect Chains»), и эхо шло
        // как есть. Телефонный режим (MODE_IN_CALL) — это то, под что
        // производители телефонов включают свою аппаратную обработку:
        // эхоподавитель, шумодав и подавление гула в самой прошивке.
        await Helper.setAndroidAudioConfiguration(
          AndroidAudioConfiguration(
            manageAudioFocus: true,
            androidAudioMode: AndroidAudioMode.inCall,
            androidAudioFocusMode: AndroidAudioFocusMode.gain,
            androidAudioStreamType: AndroidAudioStreamType.voiceCall,
            androidAudioAttributesUsageType:
                AndroidAudioAttributesUsageType.voiceCommunication,
            androidAudioAttributesContentType:
                AndroidAudioAttributesContentType.speech,
            forceHandleAudioRouting: true,
          ),
        );
      } catch (e) {
        debugPrint('KON call: режим связи не включился — $e');
      }
    }
    try {
      _local = await navigator.mediaDevices.getUserMedia({
        'audio': {
          // Базовые флаги — их понимают все платформы.
          'echoCancellation': true,
          'noiseSuppression': true,
          'autoGainControl': true,
          // Флаги движка WebRTC: на Android именно они включают полную
          // цепочку обработки (двойное эхо-подавление, шумодав второй
          // ступени, фильтр низа, подавление стука клавиатуры).
          'googEchoCancellation': true,
          'googEchoCancellation2': true,
          'googAutoGainControl': true,
          'googAutoGainControl2': true,
          'googNoiseSuppression': true,
          'googNoiseSuppression2': true,
          'googHighpassFilter': true,
          'googTypingNoiseDetection': true,
          // Desktop-эхоподавитель на Android только мешает: он рассчитан на
          // звуковую карту Windows и перебивает мобильный AEC.
          'googDAEchoCancellation': false,
        },
        'video': false,
      });
    } catch (e) {
      // Микрофон — самая частая причина молчащего звонка на новом устройстве
      // (нет доступа, занято, выключено в настройках Windows).
      debugPrint('KON call: микрофон не открылся — $e');
      rethrow;
    }
  }

  /// Кандидаты ICE, пришедшие РАНЬШЕ описания сессии (SDP).
  ///
  /// Классическая гонка WebRTC: сигналы идут разными путями, и кандидат может
  /// обогнать offer/answer. Если добавить его до setRemoteDescription, он
  /// теряется — и звонок «поднят», но тишина (03.12.2026). Копим и отдаём
  /// сразу после описания.
  final List<RTCIceCandidate> _zhdutKandidaty = [];
  bool _opisanieEst = false;

  /// Привести пояснение к звонку в порядок: сбросить накопленное.
  void _sbrositKandidaty() {
    _zhdutKandidaty.clear();
    _opisanieEst = false;
  }

  Future<void> _pcInit() async {
    // ПО УМОЛЧАНИЮ — НАПРЯМУЮ (слово Юрия 03.12.2026). Прямое соединение
    // звучит быстрее и чище, но собеседник видит наш домашний адрес.
    // Включённая настройка «скрывать мой адрес» гонит весь звук через наш
    // сервер: адрес скрыт, зато задержка чуть больше.
    final skryvat = this.skryvatIp?.call() ?? false;
    _sbrositKandidaty();
    _pc = await createPeerConnection({
      'iceServers': await _iceServers(),
      'sdpSemantics': 'unified-plan',
      if (skryvat) 'iceTransportPolicy': 'relay',
    });
    debugPrint(skryvat
        ? 'KON call: только через релей — IP скрыт'
        : 'KON call: напрямую — быстрее, адрес виден собеседнику');
    _pc!.onIceCandidate = (c) {
      final p = _peerId;
      if (c.candidate == null || p == null) return;
      // «typ relay» — значит пошли через наш TURN, а не напрямую. Видно в
      // логах сразу: сюда смотрим, когда «звонок не поднялся».
      if (c.candidate!.contains('typ relay')) {
        debugPrint('KON ice relay: пошли через TURN');
      }
      unawaited(
        otpravitSignal(
          p,
          jsonEncode({
            'p2p': 'call_ice',
            'candidate': c.candidate,
            'sdpMid': c.sdpMid,
            'sdpMLineIndex': c.sdpMLineIndex,
          }),
        ),
      );
    };
    _pc!.onTrack = (e) {
      if (e.streams.isNotEmpty) {
        remote = e.streams.first;
        _emit();
      }
    };
    // ПЕРЕХОД МЕЖДУ СЕТЯМИ (Wi-Fi ↔ LTE): старый путь ICE умирает, звонок
    // замолкает, хотя оба на месте и «соединение есть». Перезапускаем ICE —
    // WebRTC заново находит дорогу, звук возвращается без нового звонка.
    // Начинает тот, кто звонил: если оба одновременно пришлют предложение,
    // они столкнутся и звонок развалится.
    var perezapuskov = 0;
    _pc!.onConnectionState = (s) {
      // Без этой строки молчащий звонок неотличим от «не дозвонились»:
      // видно, дошло ли соединение до connected (03.12.2026).
      debugPrint('KON call: соединение $s');
      if (s == RTCPeerConnectionState.RTCPeerConnectionStateConnected) {
        if (active && state == KonCallState.connecting) {
          state = KonCallState.connected;
          connectedAt ??= _now();
          _snyatSrok();
          _emit();
        }
        return;
      }
      final ploho = s == RTCPeerConnectionState.RTCPeerConnectionStateFailed ||
          s == RTCPeerConnectionState.RTCPeerConnectionStateDisconnected;
      if (s == RTCPeerConnectionState.RTCPeerConnectionStateFailed &&
          active && state != KonCallState.connected) {
        error = 'Соединение не установлено';
        unawaited(_zavershit());
        return;
      }
      if (s == RTCPeerConnectionState.RTCPeerConnectionStateDisconnected &&
          active && state != KonCallState.connected) {
        error = 'Соединение не установлено';
        unawaited(_zavershit());
        return;
      }
      if (!ploho || !_jaZvonil || perezapuskov >= 2) return;
      perezapuskov++;
      unawaited(_perezapustitIce());
    };
    final lok = _local;
    if (lok != null) {
      for (final t in lok.getTracks()) {
        await _pc!.addTrack(t, lok);
      }
    }
  }

  /// Заново договориться о пути, не разрывая звонок (смена сети, сон).
  Future<void> _perezapustitIce() async {
    final pc = _pc;
    final p = _peerId;
    if (pc == null || p == null) return;
    try {
      debugPrint('KON call: сеть сменилась — перезапускаю ICE');
      await pc.restartIce();
      final offer = await pc.createOffer({'iceRestart': true});
      await pc.setLocalDescription(offer);
      await otpravitSignal(
        p,
        jsonEncode({'p2p': 'call_sdp', 'sdp': offer.sdp, 'type': offer.type}),
      );
    } catch (e) {
      debugPrint('KON call: ICE не перезапустился — $e');
    }
  }

  Future<void> _zavershit() async {
    _snyatSrok();
    _ostanovitPovtor();
    _signalPrishyol();
    final bylo = state;
    final p = _peerId;
    final ja = _jaZvonil;
    final sek = connectedAt != null ? _now().difference(connectedAt!).inSeconds : 0;
    try {
      final l = _local;
      if (l != null) {
        for (final t in l.getTracks()) {
          t.stop();
        }
      }
    } catch (_) {}
    await _local?.dispose();
    _local = null;
    try {
      await _pc?.close();
    } catch (_) {}
    _pc = null;
    _peerId = null;
    // ВЕРНУТЬ ЗВУК ПЛЕЕРУ.
    //
    // Пока шёл звонок, Android был в телефонном режиме. Если его не снять,
    // после разговора музыка играет приглушённо и «как из трубки» — режим
    // остаётся висеть до перезапуска. Возвращаем медиарежим и динамик.
    if (Platform.isAndroid) {
      try {
        await Helper.setSpeakerphoneOn(false);
        await Helper.setAndroidAudioConfiguration(
          AndroidAudioConfiguration.media,
        );
        debugPrint('KON call: звук возвращён плееру (медиарежим)');
      } catch (e) {
        debugPrint('KON call: режим не вернулся — $e');
      }
    }
    if (p != null && bylo != KonCallState.idle && sek > 0) {
      onItogi?.call(p, ja, sek);
    } else if (p != null && bylo != KonCallState.idle && sek == 0) {
      onItogi?.call(p, ja, 0);
    }
    state = KonCallState.idle;
    peerId = null;
    peerName = '';
    connectedAt = null;
    muted = false;
    speaker = false;
    remote = null;
    _emit();
    // Разговор кончился — возвращаем телефон в обычный звук. Без этого
    // Android остаётся в режиме разговора: рингтон и музыка идут через
    // разговорный динамик и кажутся «тихими до нуля» (Юрий, 30.11.2026).
    try {
      await const MethodChannel('kon/service').invokeMethod('callEnded');
    } catch (_) {
      // Канала нет (не Android) — хотя бы громкий динамик.
      try {
        await Helper.setSpeakerphoneOn(true);
      } catch (_) {}
    }
  }
}
