// KON v3 — ПРЯМАЯ СЕКРЕТНОСТЬ (Forward Secrecy).
//
// ЗАЧЕМ. Сейчас у KON один ключ на всю переписку: X25519(мой, его) → HKDF →
// AES-GCM. Кто получил этот ключ — прочитал всё: и прошлое, и будущее.
//
// ЧТО ЗДЕСЬ. Две вещи, которые закрывают основную дыру и не требуют менять
// релей:
//
//  1. Новая сессия — новые эфемерные ключи. Секрет сессии считается из
//     DH(статические) + DH(эфемерный, статический). Эфемерный живёт только
//     в памяти: украли долгосрочный ключ завтра — прошлые сессии не читаются.
//  2. Ключ меняется на КАЖДОЕ сообщение (симметричный храповик):
//        MK = HMAC(CK, 0x01)   — ключ этого сообщения
//        CK = HMAC(CK, 0x02)   — цепочка ушла вперёд, MK больше не получить
//     Вчерашние сообщения нельзя перечитать, даже имея сегодняшний CK.
//
// ЧЕГО ЗДЕСЬ НЕТ (честно): DH-шага полного Double Ratchet (смена эфемерных
// ключей на каждый ответ) и постквантовой части — это следующие этапы.
//
// Спецификация: docs\ЗАДАНИЯ\KON v3 — ПРЯМАЯ СЕКРЕТНОСТЬ.md
import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:pqcrypto/pqcrypto.dart';

import 'kon_contact.dart';
import 'kon_identity.dart';

/// Одна сессия с собеседником. Состояние меняется при каждом сообщении.
class KonRatchet {
  KonRatchet._({
    required Uint8List ckSend,
    required Uint8List ckRecv,
    required this.yaIniciator,
    this.pq = false,
  })  : _ckSend = ckSend,
        _ckRecv = ckRecv;

  /// Сессия гибридная (с квантовым секретом).
  final bool pq;

  /// Версия пакета: классический храповик (X25519 + эфемерный).
  static const int version = 3;

  /// Версия гибрида: тот же храповик плюс ML-KEM-768.
  ///
  /// Отдельная версия, а не «сразу 4 для всех»: старые сборки не должны
  /// получать пакеты, которых не понимают. Гибрид включается только когда
  /// собеседник сам объявил версию 4 и прислал квантовый ключ.
  static const int versionPq = 4;

  /// Граница выравнивания (та же, что в v2).
  static const int _blok = 512;

  /// Сколько пропущенных ключей держим. Мобильная сеть теряет пакеты
  /// штатно; без буфера одно потерянное сообщение остановило бы диалог.
  static const int _predelPropushchennyh = 100;

  /// Я начал сессию. От этого зависит, какая цепочка на отправку.
  final bool yaIniciator;

  Uint8List _ckSend;
  Uint8List _ckRecv;
  int _nSend = 0;
  int _nRecv = 0;

  /// Пропущенные ключи: номер → MK. Удаляются после использования.
  final Map<int, Uint8List> _propushchennye = {};

  /// Эфемерный публичный ключ этой сессии — уходит в первом пакете.
  Uint8List? _mojEphPub;

  /// Квантовый шифротекст (1088 байт) — тоже в первом пакете, только
  /// у гибридной сессии. Собеседник достанет по нему тот же секрет.
  Uint8List? _mojKemCt;



  /// Версия протокола в пакете (0 — не наш формат).
  static int verzeOf(String encoded) {
    try {
      final raw = _unb64(encoded);
      return raw.isEmpty ? 0 : raw.first;
    } catch (_) {
      return 0;
    }
  }

  /// Эфемерный ключ из первого пакета сессии. Нет — `null`.
  static List<int>? ephIz(String encoded) {
    try {
      final raw = _unb64(encoded);
      final ver = raw[0];
      if (raw.length < 34 || (ver != version && ver != versionPq) || raw[1] != 1) {
        return null;
      }
      return raw.sublist(2, 34);
    } catch (_) {
      return null;
    }
  }

  /// Постквантовый шифротекст из первого пакета сессии. Нет — `null`
  /// (собеседник на старой сборке, работаем только классикой).
  static List<int>? kemIz(String encoded) {
    try {
      final raw = _unb64(encoded);
      if (raw.isEmpty) return null;
      final ver = raw[0];
      if (ver != version && ver != versionPq) return null;
      var i = 1;
      final estEph = raw[i++] == 1;
      if (estEph) {
        if (raw.length < i + 32) return null;
        i += 32;
      }
      if (raw.length < i + 1) return null;
      if (raw[i++] != 1) return null;
      if (raw.length < i + 1088) return null;
      return raw.sublist(i, i + 1088);
    } catch (_) {
      return null;
    }
  }

  /// Сколько сообщений уже отправлено в этой сессии. Первый пакет несёт
  /// эфемерный ключ, значит это и есть признак «первый».
  int get otpravleno => _nSend;

  /// Номера для журнала: по ним видно, на каком счёте разошлись стороны.
  int get nomerOtpravki => _nSend;
  int get nomerPriema => _nRecv;

  /// Есть ли у этой сессии свой эфемерный ключ (то есть может ли она
  /// показать его новому собеседнику в первом пакете).
  bool get estEph => _mojEphPub != null;

  /// Начать сессию. Возвращает готовое состояние; публичный эфемерный ключ
  /// уйдёт в первом же пакете.
  static Future<KonRatchet> start({
    required KonIdentity me,
    required KonContact peer,
    bool sPq = false,
  }) async {
    final eph = await X25519().newKeyPair();
    final ephPub = Uint8List.fromList(await eph.extractPublicKey().then((k) => k.bytes));
    // ПОСТКВАНТОВАЯ ЧАСТЬ ОТЛАЖИВАЕТСЯ. Пока выключена: гибрид меняет
    // формат пакета, и при неполном согласовании версий собеседник получает
    // мусор. Включим, когда обмен на двух устройствах пройдёт чисто.
    Uint8List? ssPq;
    Uint8List? kemCt;
    if (sPq) {
      final pk = peer.pqPublicKey;
      if (pk == null || pk.isEmpty) {
        throw const FormatException('KON v4: у собеседника нет квантового ключа');
      }
      // Инкапсулируем секрет под его публичный ключ. Шифротекст поедет
      // в первом пакете, и он достанет тот же секрет своим приватным.
      final r = PqcKem.kyber768.encapsulate(pk);
      kemCt = r.$1;
      ssPq = r.$2;
    }
    final ck = await _soglasovat(me, peer, eph, ssPq: ssPq);
    // Порядок цепочек один и тот же у обоих: кто инициатор — тот шлёт по
    // A2B. Если KON-ID инициатора больше, цепочки меняются местами, чтобы
    // при одновременном начале не было двух разных A2B.
    final s = KonRatchet._(
      ckSend: ck.$1,
      ckRecv: ck.$2,
      yaIniciator: true,
      pq: sPq,
    );
    s._mojEphPub = ephPub;
    s._mojKemCt = kemCt;
    return s;
  }

  /// Принять сессию по эфемерному ключу из первого пакета.
  static Future<KonRatchet> accept({
    required KonIdentity me,
    required KonContact peer,
    required List<int> ephPub,
    List<int>? kemCt,
  }) async {
    Uint8List? ssPq;
    if (kemCt != null && kemCt.isNotEmpty && me.pqPrivateKey != null) {
      ssPq = PqcKem.kyber768.decapsulate(
        me.pqPrivateKey!,
        Uint8List.fromList(kemCt),
      );
    }
    final ck = await _soglasovat(
      me,
      peer,
      null,
      chuzhojEphPub: ephPub,
      ssPq: ssPq,
    );
    return KonRatchet._(
      ckSend: ck.$1,
      ckRecv: ck.$2,
      yaIniciator: false,
      pq: ssPq != null,
    );
  }

  /// Общий секрет сессии из двух DH.
  ///
  /// Инициатор: DH(мой статический, его статический) || DH(мой эфемерный, его статический).
  /// Получатель: DH(мой статический, его статический) || DH(мой статический, его эфемерный).
  /// Обе стороны получают одно и то же.
  static Future<(Uint8List, Uint8List)> _soglasovat(
    KonIdentity me,
    KonContact peer,
    KeyPair? mojEph, {
    List<int>? chuzhojEphPub,
    Uint8List? ssPq,
  }) async {
    final staticPair =
        await X25519().newKeyPairFromSeed(me.privateKey);
    final staticStatic = await X25519().sharedSecretKey(
      keyPair: staticPair,
      remotePublicKey: SimplePublicKey(peer.publicKey, type: KeyPairType.x25519),
    );
    final SecretKey ephStatic;
    if (mojEph != null) {
      ephStatic = await X25519().sharedSecretKey(
        keyPair: mojEph,
        remotePublicKey: SimplePublicKey(peer.publicKey, type: KeyPairType.x25519),
      );
    } else {
      ephStatic = await X25519().sharedSecretKey(
        keyPair: staticPair,
        remotePublicKey:
            SimplePublicKey(chuzhojEphPub!, type: KeyPairType.x25519),
      );
    }
    // Гибрид: классический секрет + квантовый. Сломать надо ОБА сразу,
    // чтобы прочитать переписку — одного взлома мало.
    final ikm = <int>[
      ...await staticStatic.extractBytes(),
      ...await ephStatic.extractBytes(),
      if (ssPq != null) ...ssPq,
    ];
    final hk = Hkdf(hmac: Hmac.sha256(), outputLength: 64);
    final root = await hk.deriveKey(
      secretKey: SecretKey(ikm),
      info: utf8.encode('KON v3 session'),
      nonce: const <int>[],
    );
    final rootBytes = await root.extractBytes();
    // Две независимые цепочки: A→B и B→A.
    final chainA2B = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
    final a2b = await chainA2B.deriveKey(
      secretKey: SecretKey(rootBytes),
      info: utf8.encode('KON v3 A2B'),
      nonce: const <int>[],
    );
    final b2a = await chainA2B.deriveKey(
      secretKey: SecretKey(rootBytes),
      info: utf8.encode('KON v3 B2A'),
      nonce: const <int>[],
    );
    // Кто «A»: тот, чей KON-ID меньше. Так обе стороны называют цепочки
    // одинаково, не обмениваясь ни одним лишним байтом.
    final jaA = me.konId.compareTo(peer.konId) < 0;
    final a = Uint8List.fromList(await a2b.extractBytes());
    final b = Uint8List.fromList(await b2a.extractBytes());
    return jaA ? (a, b) : (b, a);
  }

  /// Зашифровать сообщение. Каждый вызов даёт новый пакет и сдвигает цепочку.
  ///
  /// [pervyj] — приложить эфемерный ключ (первый пакет сессии).
  Future<String> encrypt(String plaintext, {bool pervyj = false}) async {
    final mk = await _shagnut(true);
    final n = _nSend;
    _nSend++;
    final telo = _vyrovnyat(utf8.encode(plaintext));
    final box = await AesGcm.with256bits().encrypt(
      telo,
      secretKey: SecretKey(mk),
    );
    final out = BytesBuilder();
    out.addByte(pq ? versionPq : version);
    final eph = pervyj ? _mojEphPub : null;
    out.addByte(eph != null ? 1 : 0);
    if (eph != null) out.add(eph);
    // Квантовая часть — только у гибридной сессии и только в первом пакете.
    // У версии 3 этого байта НЕТ вовсе: старые пакеты должны читаться как есть.
    if (pq) {
      final kem = pervyj ? _mojKemCt : null;
      out.addByte(kem != null ? 1 : 0);
      if (kem != null) out.add(kem);
    }
    out.add(_int64(n));
    out.add(box.nonce);
    out.add(box.cipherText);
    out.add(box.mac.bytes);
    return base64Url.encode(out.toBytes()).replaceAll('=', '');
  }

  /// Расшифровать пакет. Чужой/повторный/битый — исключение.
  Future<String> decrypt(String encoded) async {
    final raw = _unb64(encoded);
    var i = 0;
    final ver = raw[i++];
    if (ver != version && ver != versionPq) {
      throw const FormatException('KON: чужая версия пакета');
    }
    final estEph = raw[i++] == 1;
    if (estEph) i += 32;
    if (ver == versionPq) {
      // Гибридный пакет: перед номером лежит флаг квантового шифротекста.
      final estKem = raw[i++] == 1;
      if (estKem) i += 1088;
    }
    final n = _chitatInt64(raw, i);
    i += 8;
    final nonce = raw.sublist(i, i + 12);
    i += 12;
    // Остаток: шифротекст + mac 16.
    final macStart = raw.length - 16;
    final ct = raw.sublist(i, macStart);
    final mac = Mac(raw.sublist(macStart));
    // Trial-decrypt must be transactional: an unauthenticated packet must not
    // consume the receive chain or skipped-message keys. Commit state only when
    // both AEAD authentication and payload decoding succeed.
    final before = snimok();
    try {
      final mk = await _vzyatKlyuch(n);
      final clear = await AesGcm.with256bits().decrypt(
        SecretBox(ct, nonce: nonce, mac: mac),
        secretKey: SecretKey(mk),
      );
      return utf8.decode(_raspakovat(clear));
    } catch (_) {
      vosstanovit(before);
      rethrow;
    }
  }

  /// Взять ключ сообщения с номером [n]: либо из буфера пропущенных, либо
  /// шагнуть цепочкой вперёд.
  Future<Uint8List> _vzyatKlyuch(int n) async {
    final izBuf = _propushchennye.remove(n);
    if (izBuf != null) return izBuf;
    if (n < _nRecv) {
      throw const FormatException('KON v3: сообщение уже было');
    }
    // Пропущенные не теряем: складываем их ключи в буфер до лучших времён.
    while (_nRecv < n) {
      final mk = await _shagnutSync(_ckRecv);
      _propushchennye[_nRecv] = mk.$1;
      _ckRecv = mk.$2;
      _nRecv++;
      if (_propushchennye.length > _predelPropushchennyh) {
        final staryj = _propushchennye.keys.reduce((a, b) => a < b ? a : b);
        _propushchennye.remove(staryj);
      }
    }
    final mk = await _shagnutSync(_ckRecv);
    _ckRecv = mk.$2;
    _nRecv++;
    return mk.$1;
  }

  /// Снимок состояния для ПРОБНОГО чтения.
  ///
  /// Нужен, чтобы примерка чужого пакета не сожгла ключ: без снимка неудачная
  /// попытка сдвигает цепочку, и настоящий пакет с тем же номером уже не
  /// прочитать никогда. Ночью 03.12 это и дало «…» на весь диалог.
  KonRatchetSnimok snimok() => KonRatchetSnimok(
        ckRecv: Uint8List.fromList(_ckRecv),
        nRecv: _nRecv,
        propushchennye: {
          for (final e in _propushchennye.entries)
            e.key: Uint8List.fromList(e.value),
        },
      );

  /// Вернуть цепочку в состояние до пробного чтения.
  void vosstanovit(KonRatchetSnimok s) {
    _ckRecv = Uint8List.fromList(s.ckRecv);
    _nRecv = s.nRecv;
    _propushchennye.clear();
    for (final e in s.propushchennye.entries) {
      _propushchennye[e.key] = Uint8List.fromList(e.value);
    }
  }

  Future<Uint8List> _shagnut(bool send) async {
    final r = await _shagnutSync(send ? _ckSend : _ckRecv);
    if (send) {
      _ckSend = r.$2;
    } else {
      _ckRecv = r.$2;
    }
    return r.$1;
  }

  /// Один шаг храповика: MK = HMAC(CK, 0x01), CK' = HMAC(CK, 0x02).
  static Future<(Uint8List, Uint8List)> _shagnutSync(Uint8List ck) async {
    final h = Hmac.sha256();
    final mk = await h.calculateMac(const <int>[0x01], secretKey: SecretKey(ck));
    final next = await h.calculateMac(const <int>[0x02], secretKey: SecretKey(ck));
    return (Uint8List.fromList(mk.bytes), Uint8List.fromList(next.bytes));
  }
}
// --- служебное ---

/// Состояние приёмной цепочки, снятое до пробного чтения. Живёт только
/// внутри одной попытки: снял — попробовал — не сошлось — вернул.
class KonRatchetSnimok {
  const KonRatchetSnimok({
    required this.ckRecv,
    required this.nRecv,
    required this.propushchennye,
  });

  final Uint8List ckRecv;
  final int nRecv;
  final Map<int, Uint8List> propushchennye;
}


Uint8List _vyrovnyat(List<int> data) {
  // Длина текста лежит в начале блока. Короткие пакеты (сообщения) — 2 байта,
  // как всегда: старые сборки читают их как раньше. Большие (куски файлов) не
  // влезают в 2 байта — пишем метку 0xFFFF и настоящую длину следующими 4
  // байтами. Раньше большие пакеты молча обрезались, и файлы «не приходили»
  // (03.12.2026): длина 256 КБ хранилась в 2 байтах и обнулялась.
  final dlina = data.length;
  final dlinnyj = dlina > 0xFFFE;
  final zagolovok = dlinnyj ? 6 : 2;
  var blok = KonRatchet._blok;
  var nuzhno = zagolovok + dlina;
  while (blok < nuzhno) {
    blok += KonRatchet._blok;
  }
  final out = Uint8List(blok);
  if (dlinnyj) {
    out[0] = 0xFF;
    out[1] = 0xFF;
    out[2] = (dlina >> 24) & 0xFF;
    out[3] = (dlina >> 16) & 0xFF;
    out[4] = (dlina >> 8) & 0xFF;
    out[5] = dlina & 0xFF;
    out.setRange(6, 6 + dlina, data);
  } else {
    out[0] = (dlina >> 8) & 0xFF;
    out[1] = dlina & 0xFF;
    out.setRange(2, 2 + dlina, data);
  }
  return out;
}

List<int> _raspakovat(List<int> clear) {
  if (clear.length < 2) {
    throw const FormatException('KON v3: пакет короче заголовка');
  }
  int dlina;
  int nachalo;
  if (clear[0] == 0xFF && clear[1] == 0xFF) {
    // Большой пакет: 4-байтная длина после метки.
    if (clear.length < 6) {
      throw const FormatException('KON v3: пакет короче 4-байтной длины');
    }
    dlina = (clear[2] << 24) | (clear[3] << 16) | (clear[4] << 8) | clear[5];
    nachalo = 6;
  } else {
    dlina = (clear[0] << 8) | clear[1];
    nachalo = 2;
  }
  if (nachalo + dlina > clear.length) {
    throw const FormatException('KON v3: длина больше пакета');
  }
  return clear.sublist(nachalo, nachalo + dlina);
}

Uint8List _int64(int v) {
  final b = Uint8List(8);
  b.buffer.asByteData().setUint64(0, v, Endian.big);
  return b;
}

int _chitatInt64(List<int> raw, int at) =>
    Uint8List.fromList(raw.sublist(at, at + 8)).buffer.asByteData().getUint64(0, Endian.big);

Uint8List _unb64(String s) => base64Url.decode(base64Url.normalize(s));
