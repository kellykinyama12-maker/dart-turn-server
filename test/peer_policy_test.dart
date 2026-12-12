import 'package:test/test.dart';
import 'package:turn_server/turn_server.dart';

void main() {
  test('classification', () {
    final p = PeerPolicy();
    for (final (ip, cls) in <(String, PeerClass?)>[
      ('8.8.8.8', null),
      ('2606:4700::1', null),
      ('0.0.0.0', PeerClass.reserved),
      ('0.1.2.3', PeerClass.reserved),
      ('255.255.255.255', PeerClass.reserved),
      ('240.0.0.1', PeerClass.reserved),
      ('127.0.0.1', PeerClass.loopback),
      ('127.255.0.9', PeerClass.loopback),
      ('224.0.0.1', PeerClass.multicast),
      ('10.1.2.3', PeerClass.private),
      ('172.16.0.1', PeerClass.private),
      ('172.31.255.255', PeerClass.private),
      ('172.32.0.1', null),
      ('192.168.1.1', PeerClass.private),
      ('169.254.169.254', PeerClass.private),
      ('100.64.0.1', PeerClass.private),
      ('100.128.0.1', null),
      ('192.0.0.8', PeerClass.private),
      ('192.0.2.1', PeerClass.private),
      ('198.18.0.1', PeerClass.private),
      ('198.19.255.1', PeerClass.private),
      ('198.51.100.1', PeerClass.private),
      ('203.0.113.1', PeerClass.private),
      ('::', PeerClass.reserved),
      ('::1', PeerClass.loopback),
      ('ff02::1', PeerClass.multicast),
      ('fe80::1', PeerClass.private),
      ('fe80::1%eth0', PeerClass.private),
      ('fec0::1', PeerClass.private),
      ('fd00::1', PeerClass.private),
      ('2001:db8::1', PeerClass.private),
      ('100::1', PeerClass.reserved),
      ('not-an-ip', PeerClass.invalid),
      ('1.2.3', PeerClass.invalid),
    ]) {
      expect(p.classify(ip), cls, reason: ip);
    }
  });

  test('IPv4 embedded in IPv6 is judged as IPv4 (CVE-2026-27624)', () {
    final p = PeerPolicy();
    for (final ip in [
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '::127.0.0.1',
      '::ffff:0:127.0.0.1',
      '64:ff9b::127.0.0.1',
      '64:ff9b:1::7f00:1',
      '2002:7f00:1::',
    ]) {
      expect(p.classify(ip), PeerClass.loopback, reason: ip);
      expect(p.isBlocked(ip), isTrue, reason: ip);
    }
    expect(p.classify('::ffff:10.0.0.1'), PeerClass.private);
    expect(p.classify('::ffff:0.0.0.0'), PeerClass.reserved);
    expect(p.classify('::ffff:8.8.8.8'), isNull);
  });

  test('defaults block everything but public unicast', () {
    final p = PeerPolicy();
    expect(p.isBlocked('8.8.8.8'), isFalse);
    expect(p.isBlocked('10.0.0.1'), isTrue);
    expect(p.isBlocked('127.0.0.1'), isTrue);
    expect(p.isBlocked('224.0.0.1'), isTrue);
    expect(p.isBlocked('garbage'), isTrue);
  });

  test('allow options', () {
    final p = PeerPolicy(
        allowLoopback: true, allowMulticast: true, allowPrivatePeers: true);
    expect(p.isBlocked('127.0.0.1'), isFalse);
    expect(p.isBlocked('224.0.0.1'), isFalse);
    expect(p.isBlocked('10.0.0.1'), isFalse);
    expect(p.isBlocked('0.0.0.0'), isTrue, reason: 'reserved always blocked');
    expect(p.isBlocked('::'), isTrue);
  });

  test('allowed and denied ranges', () {
    final p = PeerPolicy(
      allowedPeers: ['192.168.2.50', '10.0.0.0/8', '2001:db8::/32'],
      deniedPeers: ['8.8.0.0/16', '10.1.0.0/16'],
    );
    expect(p.isBlocked('192.168.2.50'), isFalse);
    expect(p.isBlocked('192.168.2.51'), isTrue);
    expect(p.isBlocked('10.1.2.3'), isFalse,
        reason: 'allowed wins over denied');
    expect(p.isBlocked('8.8.8.8'), isTrue);
    expect(p.isBlocked('8.9.8.8'), isFalse);
    expect(p.isBlocked('2001:db8::5'), isFalse);
    expect(p.isBlocked('::ffff:192.168.2.50'), isFalse,
        reason: 'a v4 range matches a mapped address');
    expect(p.isBlocked('::ffff:8.8.1.1'), isTrue);
    expect(PeerPolicy(allowedPeers: ['0.0.0.0/0']).isBlocked('0.0.0.0'), isTrue,
        reason: 'reserved can not be allowed');
    expect(PeerPolicy(allowedPeers: ['172.16.0.0/12']).isBlocked('172.20.1.1'),
        isFalse);
    expect(PeerPolicy(allowedPeers: ['172.16.0.0/12']).isBlocked('172.32.1.1'),
        isFalse,
        reason: 'public anyway');
    expect(
        PeerPolicy(deniedPeers: ['1.2.3.0/25']).isBlocked('1.2.3.127'), isTrue);
    expect(PeerPolicy(deniedPeers: ['1.2.3.0/25']).isBlocked('1.2.3.128'),
        isFalse);
  });

  test('bad ranges throw at construction', () {
    for (final bad in [
      'nope',
      '10.0.0.0/33',
      '::/129',
      '1.2.3.4/x',
      '1.2.3.4/-1'
    ]) {
      expect(() => PeerPolicy(allowedPeers: [bad]), throwsFormatException,
          reason: bad);
    }
  });

  test('isExplicitlyAllowed', () {
    expect(
        PeerPolicy(allowedPeers: ['10.0.0.1']).isExplicitlyAllowed('10.0.0.1'),
        isTrue);
    expect(PeerPolicy().isExplicitlyAllowed('127.0.0.1'), isFalse);
    expect(PeerPolicy(allowLoopback: true).isExplicitlyAllowed('127.0.0.1'),
        isTrue);
    expect(PeerPolicy(allowLoopback: true).isExplicitlyAllowed('8.8.8.8'),
        isFalse);
    expect(PeerPolicy().isExplicitlyAllowed('x'), isFalse);
  });
}
