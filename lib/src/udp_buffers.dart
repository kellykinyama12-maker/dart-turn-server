// UDP socket buffer sizes - one rule for every socket that carries media: the
// server's UDP listener, its relay sockets (one per allocation) and a TURN
// client's transport.
//
// The OS default receive buffer (Linux: 208 KB) holds about 180 datagrams.
// A WebRTC data channel at full rate delivers them in bursts faster than one
// event-loop turn drains them; at 4 MB none are lost. The kernel caps the
// request at net.core.rmem_max / wmem_max, silently.

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

const defaultSocketBufferSize = 4 << 20;

/// The size an option asks for: null - the default; 0 or false - the OS's
/// own; a positive integer - that many bytes. Anything else throws.
int checkedSocketBufferSize(Object? v, [String what = 'socketBufferSize']) {
  if (v == null) return defaultSocketBufferSize;
  if (v == 0 || v == false) return 0;
  if (v is! int || v < 0 || v > 0x7fffffff) {
    throw RangeError('$what must be a positive integer (bytes), 0 or false, '
        'got $v');
  }
  return v;
}

// SOL_SOCKET / SO_SNDBUF / SO_RCVBUF.
(int, int, int)? _bufferOptions() {
  if (Platform.isLinux || Platform.isAndroid) return (1, 7, 8);
  if (Platform.isWindows || Platform.isMacOS || Platform.isIOS) {
    return (0xffff, 0x1001, 0x1002);
  }
  return null;
}

/// Set both buffers of [s] to [size] (none for 0), best effort.
void applySocketBufferSize(RawDatagramSocket s, int size) {
  if (size <= 0) return;
  final o = _bufferOptions();
  if (o == null) return;
  for (final opt in [o.$2, o.$3]) {
    try {
      s.setRawOption(RawSocketOption.fromInt(o.$1, opt, size));
    } catch (_) {}
  }
}

/// The receive buffer of [s] as the OS reports it; null if unknown.
int? receiveBufferSize(RawDatagramSocket s) {
  final o = _bufferOptions();
  if (o == null) return null;
  try {
    final b = s.getRawOption(RawSocketOption(o.$1, o.$3, Uint8List(4)));
    return ByteData.sublistView(b).getInt32(0, Endian.host);
  } catch (_) {
    return null;
  }
}

/// Sends datagrams on [socket], retrying the ones it refuses. A refused
/// send returns 0 and sends nothing - Windows refuses most back-to-back
/// sends, so a burst (a flight, relayed media) lost all but the first few.
/// What waits is capped at [maxQueued] datagrams: past it a datagram is
/// dropped, as a full socket buffer would.
class DatagramSender {
  final RawDatagramSocket socket;
  final int maxQueued;
  final _queue = <(List<int>, InternetAddress, int, void Function(Object)?)>[];
  Timer? _timer;
  bool _closed = false;

  /// Datagrams dropped because the queue was full.
  int dropped = 0;

  DatagramSender(this.socket, {this.maxQueued = 4096});

  int get queued => _queue.length;

  /// Send [data] to ([address], [port]); [onError] gets a send that threw.
  void send(List<int> data, InternetAddress address, int port,
      [void Function(Object error)? onError]) {
    if (_closed) return;
    if (_queue.isEmpty) {
      try {
        if (socket.send(data, address, port) > 0) return;
      } catch (e) {
        onError?.call(e);
        return;
      }
    }
    if (_queue.length >= maxQueued) {
      dropped++;
      return;
    }
    _queue.add((data, address, port, onError));
    _timer ??= Timer(const Duration(milliseconds: 1), _flush);
  }

  void _flush() {
    _timer = null;
    while (_queue.isNotEmpty && !_closed) {
      final (d, a, p, onError) = _queue.first;
      try {
        if (socket.send(d, a, p) == 0) {
          _timer = Timer(const Duration(milliseconds: 1), _flush);
          return;
        }
      } catch (e) {
        onError?.call(e);
      }
      _queue.removeAt(0);
    }
  }

  /// Drop what waits; nothing more is sent.
  void close() {
    _closed = true;
    _timer?.cancel();
    _queue.clear();
  }
}
