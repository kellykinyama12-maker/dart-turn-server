// A dart:io Socket over a RawSocket (or RawSecureSocket).
//
// dart:io's SecureSocket.secureServer detaches the TCP socket it is given,
// after which nothing can close it: a client that connects and never sends
// a ClientHello holds the connection for good, whatever handshakeTimeout
// says. So the server runs its handshakes on a RawSocket it can still close,
// and wraps the RawSecureSocket that comes out of them as a Socket - what
// the stream code and HttpServer (for wss) take.

import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// [raw] as a [Socket]. Reading starts when the stream is listened to and
/// follows its pause/resume; writes are queued and drained as the socket
/// allows.
Socket socketFromRaw(RawSocket raw) => _RawSocketAdapter(raw);

class _RawSocketAdapter extends Stream<Uint8List> implements Socket {
  final RawSocket _raw;
  late final StreamController<Uint8List> _in = StreamController(
      onListen: () => _reading(true),
      onPause: () => _reading(false),
      onResume: () => _reading(true));
  final _out = ListQueue<Uint8List>();
  int _off = 0;
  Completer<void>? _flushed;
  final _done = Completer<Object?>();
  bool _closing = false;
  bool _closed = false;

  @override
  Encoding encoding = utf8;

  _RawSocketAdapter(this._raw) {
    _raw.readEventsEnabled = false;
    _raw.writeEventsEnabled = false;
    _raw.listen(_onEvent, onError: _fail, onDone: _finish);
  }

  void _reading(bool on) {
    if (!_closed) _raw.readEventsEnabled = on;
  }

  void _onEvent(RawSocketEvent e) {
    switch (e) {
      case RawSocketEvent.read:
        if (!_in.hasListener || _in.isPaused) {
          _raw.readEventsEnabled = false;
          return;
        }
        final d = _raw.read();
        if (d != null && d.isNotEmpty) _in.add(d);
      case RawSocketEvent.write:
        _pump();
      case RawSocketEvent.readClosed:
        if (!_in.isClosed) _in.close();
      case RawSocketEvent.closed:
        _finish();
    }
  }

  void _pump() {
    while (_out.isNotEmpty) {
      final b = _out.first;
      final int n;
      try {
        n = _raw.write(b, _off);
      } catch (e) {
        _fail(e);
        return;
      }
      _off += n;
      if (_off < b.length) {
        _raw.writeEventsEnabled = true;
        return;
      }
      _out.removeFirst();
      _off = 0;
    }
    final f = _flushed;
    _flushed = null;
    f?.complete();
    if (_closing) _shutdown();
  }

  void _shutdown() {
    try {
      _raw.shutdown(SocketDirection.send);
    } catch (_) {}
    if (!_done.isCompleted) _done.complete(this);
  }

  void _fail(Object e) {
    if (!_in.isClosed) {
      _in.addError(e);
      _in.close();
    }
    final f = _flushed;
    _flushed = null;
    f?.completeError(e);
    destroy();
  }

  void _finish() {
    if (!_in.isClosed) _in.close();
    destroy();
  }

  // ---------------------------------------------------------- Stream --

  @override
  StreamSubscription<Uint8List> listen(void Function(Uint8List)? onData,
          {Function? onError, void Function()? onDone, bool? cancelOnError}) =>
      _in.stream.listen(onData,
          onError: onError, onDone: onDone, cancelOnError: cancelOnError);

  // ---------------------------------------------------------- IOSink --

  @override
  void add(List<int> data) {
    if (_closed || _closing || data.isEmpty) return;
    _out.add(data is Uint8List ? data : Uint8List.fromList(data));
    if (_out.length == 1 && _off == 0) _pump();
  }

  @override
  Future<void> flush() {
    if (_out.isEmpty || _closed) return Future.value();
    return (_flushed ??= Completer<void>()).future;
  }

  @override
  Future close() {
    if (!_closing && !_closed) {
      _closing = true;
      if (_out.isEmpty) _shutdown();
    }
    return _done.future;
  }

  @override
  Future get done => _done.future;

  @override
  void destroy() {
    if (_closed) return;
    _closed = true;
    _out.clear();
    try {
      _raw.close();
    } catch (_) {}
    if (!_in.isClosed) _in.close();
    final f = _flushed;
    _flushed = null;
    f?.complete();
    if (!_done.isCompleted) _done.complete(this);
  }

  @override
  void addError(Object error, [StackTrace? stackTrace]) => _fail(error);

  @override
  Future addStream(Stream<List<int>> stream) async {
    await for (final b in stream) {
      add(b);
    }
  }

  @override
  void write(Object? object) => add(encoding.encode('$object'));

  @override
  void writeAll(Iterable objects, [String separator = '']) =>
      write(objects.join(separator));

  @override
  void writeln([Object? object = '']) => write('$object\n');

  @override
  void writeCharCode(int charCode) => write(String.fromCharCode(charCode));

  // ---------------------------------------------------------- Socket --

  @override
  int get port => _raw.port;
  @override
  int get remotePort => _raw.remotePort;
  @override
  InternetAddress get address => _raw.address;
  @override
  InternetAddress get remoteAddress => _raw.remoteAddress;

  @override
  bool setOption(SocketOption option, bool enabled) =>
      _raw.setOption(option, enabled);
  @override
  Uint8List getRawOption(RawSocketOption option) => _raw.getRawOption(option);
  @override
  void setRawOption(RawSocketOption option) => _raw.setRawOption(option);
}
