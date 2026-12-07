import 'dart:async';

import 'package:flutter/services.dart';

/// ССЫЛКА-ПРИГЛАШЕНИЕ KON, ПРИШЕДШАЯ СНАРУЖИ (просьба Юрия, 30.11.2026:
/// «хочу навести камеру — и сразу в KON, а не искать, куда вставить»).
///
/// Та же ссылка `kon://connect?key=…&name=…`, что зашита в QR-код. Схему
/// `kon` объявляет манифест Android, поэтому её понимает **любой** чужой
/// сканер, камера или браузер: система сама предлагает нашу программу.
///
/// Мост к `MainActivity.kt`, канал `kon/link`:
/// - `vzyat` — ссылка, с которой программу только что открыли (или `null`);
/// - `ssylka` — ссылка, пришедшая уже на живое окно (`onNewIntent`).
///
/// Почему храним ещё и [String] у себя: мост может позвать раньше, чем экран
/// успеет подписаться на поток, — без запаса ссылка пропала бы молча.
class KonLink {
  KonLink._();

  static const MethodChannel _kanal = MethodChannel('kon/link');

  static final StreamController<String> _ssylki =
      StreamController<String>.broadcast();

  /// Ссылки, приходящие на уже открытую программу.
  static Stream<String> get ssylki => _ssylki.stream;

  /// Ссылка, которая пришла раньше, чем экран подписался.
  static String? _ozhidaet;

  static bool _slushaem = false;

  /// Начать слушать. Повторный вызов ничего не ломает: окно могут пересоздать
  /// над живым движком.
  static void slushat() {
    if (_slushaem) return;
    _slushaem = true;
    _kanal.setMethodCallHandler((vyzov) async {
      if (vyzov.method != 'ssylka') return null;
      final s = vyzov.arguments;
      if (s is String && s.isNotEmpty) _prihvatit(s);
      return true;
    });
  }

  /// Ссылка, с которой программу открыли снаружи. Забирается один раз — иначе
  /// один и тот же контакт предложили бы дважды.
  static Future<String?> vzyat() async {
    final zhdet = _ozhidaet;
    if (zhdet != null) {
      _ozhidaet = null;
      return zhdet;
    }
    try {
      final s = await _kanal.invokeMethod<String>('vzyat');
      if (s == null || s.isEmpty) return null;
      return s;
    } on MissingPluginException {
      // Windows, телевизор и сборки без этого моста: снаружи ссылки не приходят.
      return null;
    } catch (_) {
      return null;
    }
  }

  static void _prihvatit(String s) {
    if (_ssylki.hasListener) {
      _ssylki.add(s);
    } else {
      _ozhidaet = s;
    }
  }
}
