// Address helpers shared by the socket and server layers: Node's text form
// of an address, its isIP checks, and the interface list (os.networkInterfaces).

import 'dart:io';

import 'wire.dart';

/// Node's text form of [a]: RFC 5952, IPv4-mapped as `::ffff:a.b.c.d`, no
/// scope id.
String ipText(InternetAddress a) =>
    a.type == InternetAddressType.IPv4 ? a.address : formatIpv6(a.rawAddress);

/// Node's net.isIP: 4, 6 or 0.
int isIP(String? s) {
  if (s == null || s.isEmpty) return 0;
  final a = InternetAddress.tryParse(s);
  if (a == null) return 0;
  return a.type == InternetAddressType.IPv4 ? 4 : 6;
}

bool isIPv4(String? s) => isIP(s) == 4;
bool isIPv6(String? s) => isIP(s) == 6;

/// A dual-stack socket reports an IPv4 peer as `::ffff:a.b.c.d`; unwrapped
/// before it is used anywhere (the client's XOR-MAPPED-ADDRESS, the 5-tuple
/// key, the nonce binding).
String unmapIPv4(String ip) =>
    ip.startsWith('::ffff:') && isIPv4(ip.substring(7)) ? ip.substring(7) : ip;

/// One address of one interface.
class NetIf {
  final String address;
  final bool v4;

  /// Loopback.
  final bool internal;
  const NetIf(this.address, {required this.v4, this.internal = false});
}

/// os.networkInterfaces(), flattened. Injectable for tests.
typedef InterfaceLister = Future<List<NetIf>> Function();

Future<List<NetIf>> systemInterfaces() async {
  final list = await NetworkInterface.list(
      includeLoopback: true, includeLinkLocal: true);
  return [
    for (final i in list)
      for (final a in i.addresses)
        NetIf(ipText(a),
            v4: a.type == InternetAddressType.IPv4, internal: a.isLoopback),
  ];
}
