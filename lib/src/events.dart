// Node's EventEmitter, as the JavaScript relies on it: listeners run
// synchronously in registration order, `listenerCount` decides whether a hook
// is asked at all, and an 'error' with no listener throws.

class _Listener {
  final Function fn;
  final bool once;
  _Listener(this.fn, this.once);
}

class EventEmitter {
  final _listeners = <String, List<_Listener>>{};

  void on(String event, Function listener) =>
      (_listeners[event] ??= []).add(_Listener(listener, false));

  void once(String event, Function listener) =>
      (_listeners[event] ??= []).add(_Listener(listener, true));

  void off(String event, Function listener) {
    final l = _listeners[event];
    if (l == null) return;
    final i = l.lastIndexWhere((e) => e.fn == listener);
    if (i >= 0) l.removeAt(i);
  }

  void removeAllListeners([String? event]) =>
      event == null ? _listeners.clear() : _listeners.remove(event);

  int listenerCount(String event) => _listeners[event]?.length ?? 0;

  /// Call every listener of [event] with [args]; false if there were none.
  bool emit(String event, [List<Object?> args = const []]) {
    final l = _listeners[event];
    if (l == null || l.isEmpty) {
      if (event == 'error') {
        final e = args.isEmpty ? null : args.first;
        throw e ?? StateError('Unhandled error event');
      }
      return false;
    }
    for (final e in List.of(l)) {
      if (e.once) l.remove(e);
      Function.apply(e.fn, args);
    }
    return true;
  }
}
