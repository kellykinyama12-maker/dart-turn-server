// Byte-stream plumbing shared by the server's TCP/TLS connections and the
// client's: STUN/ChannelData framing (RFC 8489 §6.2.2, RFC 8656 §12.5) and a
// writer that knows how much is still queued (Node's writableLength, which
// dart:io sockets don't expose).

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'wire.dart';

/// Splits a byte stream into STUN messages and (padded) ChannelData frames.
/// STUN over TCP is self-delimiting: no length prefix of its own.
class StreamFramer {
  /// On an unrecognised first byte: skip it and resynchronise (true), or
  /// report bad framing (false - the server's choice: nothing after a bad
  /// byte can be trusted to line up, and a client sending junk would keep
  /// the server scanning it forever).
  final bool resync;
  Uint8List _buf = Uint8List(0);
  bool _stopped = false;

  StreamFramer({this.resync = false});

  /// Bytes received but not yet a whole frame.
  Uint8List get pending => _buf;

  /// No more frames from this framer (the stream changed hands, or closed).
  void stop() => _stopped = true;

  /// The bytes past the last frame, handed over (RFC 6062: after a
  /// ConnectionBind they are the peer's).
  Uint8List takePending() {
    final b = _buf;
    _buf = Uint8List(0);
    return b;
  }

  /// Add [chunk]; [onFrame] for each complete frame. False on bad framing.
  bool add(List<int> chunk, void Function(Uint8List frame) onFrame) {
    if (_stopped) return true;
    if (_buf.isEmpty) {
      _buf = chunk is Uint8List ? chunk : Uint8List.fromList(chunk);
    } else {
      _buf = (BytesBuilder(copy: false)
            ..add(_buf)
            ..add(chunk))
          .takeBytes();
    }
    var off = 0;
    while (!_stopped && _buf.length - off >= 4) {
      final n = stunStreamFrameLength(_buf, off, _buf.length - off);
      if (n == -1) {
        if (!resync) {
          _buf = Uint8List(0);
          return false;
        }
        off++;
        continue;
      }
      if (n == 0 || _buf.length - off < n) break;
      // A view: _buf is replaced, never written to.
      final frame = Uint8List.sublistView(_buf, off, off + n);
      off += n;
      onFrame(frame);
    }
    if (off > 0) _buf = Uint8List.sublistView(_buf, off);
    return true;
  }
}

/// Writes to an [IOSink] one batch at a time, tracking what is queued and
/// not yet flushed ([pending]) - the measure relayed media is dropped by
/// when a stream client can't keep up.
class StreamWriter {
  final IOSink sink;
  final void Function(Object error)? onError;
  final _queue = <Uint8List>[];
  int _pending = 0;
  bool _flushing = false;
  bool _closed = false;
  Completer<void>? _idle;

  StreamWriter(this.sink, {this.onError});

  /// Bytes accepted and not yet written out.
  int get pending => _pending;
  bool get closed => _closed;

  /// Completes once everything queued so far is written.
  Future<void> get drained => (!_flushing && _queue.isEmpty) || _closed
      ? Future.value()
      : (_idle ??= Completer<void>()).future;

  void add(Uint8List b) {
    if (_closed) return;
    _queue.add(b);
    _pending += b.length;
    _pump();
  }

  void _pump() {
    if (_flushing || _queue.isEmpty || _closed) return;
    final batch = List.of(_queue);
    _queue.clear();
    var n = 0;
    try {
      for (final b in batch) {
        sink.add(b);
        n += b.length;
      }
    } catch (e) {
      _fail(e);
      return;
    }
    _flushing = true;
    sink.flush().then((_) {
      _flushing = false;
      _pending -= n;
      if (_queue.isEmpty) {
        _idle?.complete();
        _idle = null;
      }
      _pump();
    }, onError: _fail);
  }

  void _fail(Object e) {
    _flushing = false;
    _closed = true;
    _queue.clear();
    _idle?.complete();
    _idle = null;
    onError?.call(e);
  }

  /// Write what is queued, then close the sink.
  Future<void> close() async {
    if (!_closed && (_flushing || _queue.isNotEmpty)) {
      await (_idle ??= Completer<void>()).future;
    }
    _closed = true;
    try {
      await sink.close();
    } catch (_) {}
  }
}

/// ChannelData (first byte 0x40-0x4F) or a Data indication (type 0x0017):
/// relayed media, which may be dropped; anything else is a STUN response.
bool isRelayedData(List<int> b) =>
    b.isNotEmpty &&
    ((b[0] >= 0x40 && b[0] <= 0x4F) ||
        (b[0] == 0x00 && b.length > 1 && b[1] == 0x17));

/// [head] (bytes a caller already read off the stream) followed by [s].
Stream<List<int>> withHead(List<int>? head, Stream<List<int>> s) async* {
  if (head != null && head.isNotEmpty) yield head;
  yield* s;
}

/// A PEM given as text, as bytes, or as the path of a file holding it.
List<int>? loadPem(Object? v) {
  if (v == null) return null;
  if (v is List<int>) return v;
  final s = v as String;
  if (s.contains('-----')) return s.codeUnits;
  return File(s).readAsBytesSync();
}
