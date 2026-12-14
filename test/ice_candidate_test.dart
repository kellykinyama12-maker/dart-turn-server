import 'package:test/test.dart';
import 'package:turn_server/turn_server.dart';

IceCandidate cand({
  String foundation = '1',
  int component = 1,
  String protocol = 'udp',
  int priority = 2130706431,
  String ip = '192.0.2.1',
  int port = 5000,
  String type = 'host',
  String? relatedAddress,
  int? relatedPort,
  String? tcpType,
  Map<String, String?>? extensions,
}) =>
    IceCandidate(
      foundation: foundation,
      component: component,
      protocol: protocol,
      priority: priority,
      ip: ip,
      port: port,
      type: type,
      relatedAddress: relatedAddress,
      relatedPort: relatedPort,
      tcpType: tcpType,
      extensions: extensions,
    );

// (input line, formatCandidate(parseCandidate(line)) or null when it does not
// parse, validateCandidate of the parsed candidate). Produced by running the
// JS reference (ice_candidate.js) on each line.
const List<(String, String?, List<String>?)> golden = [
  (
    'a=candidate:1 1 UDP 2130706431 10.0.1.1 8998 typ host',
    '1 1 udp 2130706431 10.0.1.1 8998 typ host',
    null
  ),
  (
    'a=candidate:2 1 UDP 1694498815 192.0.2.3 45664 typ srflx raddr 10.0.1.1 '
        'rport 8998',
    '2 1 udp 1694498815 192.0.2.3 45664 typ srflx raddr 10.0.1.1 rport 8998',
    null
  ),
  (
    'candidate:842163049 1 udp 1677729535 1.2.3.4 59999 typ srflx raddr '
        '0.0.0.0 rport 0 generation 0 ufrag sXmE network-cost 999',
    '842163049 1 udp 1677729535 1.2.3.4 59999 typ srflx raddr 0.0.0.0 rport 0 '
        'generation 0 ufrag sXmE network-cost 999',
    null
  ),
  (
    'candidate:0 1 UDP 2122252543 a5c0f1ce-2c4e-4f3b-9d2a-0123456789ab.local '
        '51234 typ host',
    '0 1 udp 2122252543 a5c0f1ce-2c4e-4f3b-9d2a-0123456789ab.local 51234 '
        'typ host',
    null
  ),
  (
    'candidate:1 1 TCP 2105458943 192.168.1.2 9 typ host tcptype ACTIVE',
    '1 1 tcp 2105458943 192.168.1.2 9 typ host tcptype active',
    null
  ),
  (
    'candidate:3 2 udp 41885694 2001:db8::5 3478 typ relay raddr fe80::1%eth0 '
        'rport 5000 network-id 1',
    '3 2 udp 41885694 2001:db8::5 3478 typ relay raddr fe80::1 rport 5000 '
        'network-id 1',
    null
  ),
  (
    'candidate:4 1 udp 2130706431 fe80::1%25 1234 typ host',
    '4 1 udp 2130706431 fe80::1 1234 typ host',
    null
  ),
  (
    'A=candidate:5 1 udp 1 1.1.1.1 1 typ HOST',
    '5 1 udp 1 1.1.1.1 1 typ host',
    null
  ),
  // `a=` is stripped, then `candidate:` is not at the start any more.
  (
    'a= candidate:5 1 udp 1 1.1.1.1 1 typ host',
    'candidate:5 1 udp 1 1.1.1.1 1 typ host',
    ['foundation contains non-ice-char']
  ),
  (
    '  \t a=candidate:6\t1  udp   2  1.1.1.1 2 typ  prflx  \r\n',
    '6 1 udp 2 1.1.1.1 2 typ prflx',
    null
  ),
  ('7 1 udp 3 1.1.1.1 3 typ host', '7 1 udp 3 1.1.1.1 3 typ host', null),
  (
    'Candidate:7 1 udp 3 1.1.1.1 3 typ host',
    'Candidate:7 1 udp 3 1.1.1.1 3 typ host',
    ['foundation contains non-ice-char']
  ),
  (
    'a=a=candidate:7 1 udp 3 1.1.1.1 3 typ host',
    'a=candidate:7 1 udp 3 1.1.1.1 3 typ host',
    ['foundation contains non-ice-char']
  ),
  ('8 1 udp 3 1.1.1.1 3 TYP host', null, null),
  ('8 1 udp 3 1.1.1.1 3 typ', null, null),
  ('8 1 udp 3 1.1.1.1 3 host foo', null, null),
  ('9 x udp 3 1.1.1.1 3 typ host', null, null),
  ('9 1 udp x 1.1.1.1 3 typ host', null, null),
  ('9 1 udp 3 1.1.1.1 x typ host', null, null),
  // parseInt semantics: the leading digits count.
  ('9 1x udp 3y 1.1.1.1 80abc typ host', '9 1 udp 3 1.1.1.1 80 typ host', null),
  (
    '9 +1 udp -3 1.1.1.1 -0 typ host',
    '',
    ['priority must be integer 1..(2^31-1)']
  ),
  ('9 0x10 udp 3 1.1.1.1 3 typ host', '', ['component must be integer 1..256']),
  ('9 1 udp 1e3 1.1.1.1 3 typ host', '9 1 udp 1 1.1.1.1 3 typ host', null),
  (
    '10 1 udp 3 1.1.1.1 3 typ host extra',
    '10 1 udp 3 1.1.1.1 3 typ host',
    null
  ),
  (
    '10 1 udp 3 1.1.1.1 3 typ host raddr',
    '10 1 udp 3 1.1.1.1 3 typ host',
    null
  ),
  (
    '10 1 udp 3 1.1.1.1 3 typ host rport abc',
    '10 1 udp 3 1.1.1.1 3 typ host',
    null
  ),
  (
    '10 1 udp 3 1.1.1.1 3 typ host rport 5 rport abc',
    '10 1 udp 3 1.1.1.1 3 typ host rport 5',
    null
  ),
  (
    '10 1 udp 3 1.1.1.1 3 typ host rport 12x',
    '10 1 udp 3 1.1.1.1 3 typ host rport 12',
    null
  ),
  (
    '10 1 udp 3 1.1.1.1 3 typ host raddr a raddr b',
    '10 1 udp 3 1.1.1.1 3 typ host raddr b',
    ['relatedAddress set but relatedPort missing']
  ),
  (
    '10 1 udp 3 1.1.1.1 3 typ host foo 1 foo 2 bar 3',
    '10 1 udp 3 1.1.1.1 3 typ host foo 2 bar 3',
    null
  ),
  // Keys are case-sensitive: these are unknown extensions.
  (
    '10 1 udp 3 1.1.1.1 3 typ host RADDR 1.2.3.4 TcpType Passive',
    '10 1 udp 3 1.1.1.1 3 typ host RADDR 1.2.3.4 TcpType Passive',
    null
  ),
  (
    '10 1 udp 3 1.1.1.1 3 typ host tcptype SO',
    '10 1 udp 3 1.1.1.1 3 typ host tcptype so',
    ['tcpType only valid with tcp protocol']
  ),
  (
    '11 300 udp 9999999999 1.1.1.1 70000 typ weird',
    '',
    [
      'component must be integer 1..256',
      'priority must be integer 1..(2^31-1)',
      'port must be integer 0..65535'
    ]
  ),
  (
    '11 0 udp 0 1.1.1.1 0 typ host',
    '',
    ['component must be integer 1..256', 'priority must be integer 1..(2^31-1)']
  ),
  ('f+/g 1 udp 3 1.1.1.1 3 typ host', 'f+/g 1 udp 3 1.1.1.1 3 typ host', null),
  (
    'f-g 1 udp 3 1.1.1.1 3 typ host',
    'f-g 1 udp 3 1.1.1.1 3 typ host',
    ['foundation contains non-ice-char']
  ),
  (
    '123456789012345678901234567890123 1 udp 3 1.1.1.1 3 typ host',
    '123456789012345678901234567890123 1 udp 3 1.1.1.1 3 typ host',
    ['foundation length must be 1..32']
  ),
  (
    '12 1 udp 3 host.example.com 3 typ host',
    '12 1 udp 3 host.example.com 3 typ host',
    null
  ),
  (
    '12 1 sctp 3 1.1.1.1 3 typ host tcptype active',
    '12 1 sctp 3 1.1.1.1 3 typ host tcptype active',
    ['tcpType only valid with tcp protocol']
  ),
  (
    '12 1 tcp 3 1.1.1.1 3 typ host tcptype simultaneous',
    '12 1 tcp 3 1.1.1.1 3 typ host tcptype simultaneous',
    ['tcpType must be one of: active, passive, so']
  ),
  (
    '12 1 udp 3 1.1.1.1 3 typ host raddr 1.2.3.4',
    '12 1 udp 3 1.1.1.1 3 typ host raddr 1.2.3.4',
    ['relatedAddress set but relatedPort missing']
  ),
  (
    '12 1 udp 3 1.1.1.1 3 typ host rport 99999',
    '12 1 udp 3 1.1.1.1 3 typ host rport 99999',
    ['relatedPort must be integer 0..65535']
  ),
  (
    '12 1 udp 3 1.1.1.1 3 typ host ext\u00e9 v',
    '12 1 udp 3 1.1.1.1 3 typ host ext\u00e9 v',
    ['extension name "ext\u00e9" is not a token']
  ),
  (
    '12 1 udp 3 1.1.1.1 3 typ host ext v\u00e9',
    '12 1 udp 3 1.1.1.1 3 typ host ext v\u00e9',
    ['extension "ext" value has non-VCHAR']
  ),
  (
    '12 1 udp 3 1.1.1.1 3 typ ho/st',
    '12 1 udp 3 1.1.1.1 3 typ ho/st',
    ['type must be a token']
  ),
  (
    '12 1 ud(p 3 1.1.1.1 3 typ host',
    '12 1 ud(p 3 1.1.1.1 3 typ host',
    ['protocol must be a token']
  ),
  // JS \s and trim cover NBSP and BOM but not NEL (U+0085).
  ('12\u00a01 udp 3 1.1.1.1 3 typ host', '12 1 udp 3 1.1.1.1 3 typ host', null),
  (
    '\u0085candidate:1 1 udp 3 1.1.1.1 3 typ host',
    '\u0085candidate:1 1 udp 3 1.1.1.1 3 typ host',
    ['foundation contains non-ice-char']
  ),
  (
    '\ufeffcandidate:1 1 udp 3 1.1.1.1 3 typ host',
    '1 1 udp 3 1.1.1.1 3 typ host',
    null
  ),
  (
    '1 1 udp 2147483648 1.1.1.1 3 typ host',
    '1 1 udp 2147483648 1.1.1.1 3 typ host',
    ['priority must be integer 1..(2^31-1)']
  ),
  ('', null, null),
  ('   ', null, null),
  ('candidate:', null, null),
];

void main() {
  group('golden vectors from the JS reference', () {
    for (final (line, formatted, errors) in golden) {
      test(line.isEmpty ? '(empty)' : line, () {
        final c = parseCandidate(line);
        if (formatted == null) {
          expect(c, isNull);
          return;
        }
        expect(c, isNotNull);
        expect(formatCandidate(c), formatted);
        expect(validateCandidate(c), errors);
      });
    }
  });

  group('computeCandidatePriority', () {
    test('RFC 8445 §5.1.2 recommended values', () {
      expect(computeCandidatePriority('host'), 2130706431);
      expect(computeCandidatePriority('srflx'), 1694498815);
      expect(computeCandidatePriority('prflx'), 1862270975);
      expect(computeCandidatePriority('relay'), 16777215);
      expect(computeCandidatePriority('relay', 0, 256), 0);
      expect(computeCandidatePriority('host', 65535, 2), 2130706430);
      expect(computeCandidatePriority('host', 0), 2113929471);
    });

    test('the formula, term by term', () {
      expect(computeCandidatePriority('srflx', 300, 7),
          100 * (1 << 24) + 300 * 256 + 249);
    });

    test('unknown and differently cased types have preference 0', () {
      expect(computeCandidatePriority('weird'), 16777215);
      expect(computeCandidatePriority('HOST'), 16777215);
      expect(computeCandidatePriority(null), 16777215);
    });

    test('defaults: null localPref is 65535, null or 0 component is 1', () {
      expect(computeCandidatePriority('host', null, null), 2130706431);
      expect(computeCandidatePriority('host', null, 0), 2130706431);
    });

    test('no range checks (as upstream)', () {
      expect(computeCandidatePriority('host', 100, -1), 2113955073);
    });

    test('host type preference overflows int32 without bit-shift trouble', () {
      expect(computeCandidatePriority('host'), greaterThan(1 << 30));
    });

    test('Object.prototype names are just unknown types', () {
      // Upstream returns NaN for these: TYPE_PREFERENCE['constructor'] is a
      // function.
      expect(computeCandidatePriority('constructor'), 16777215);
      expect(computeCandidatePriority('__proto__'), 16777215);
    });

    test('constants', () {
      expect(typePreference,
          {'host': 126, 'prflx': 110, 'srflx': 100, 'relay': 0});
      expect(standardTypes, ['host', 'srflx', 'prflx', 'relay']);
      expect(standardTcpTypes, ['active', 'passive', 'so']);
      expect(endOfCandidatesLine, 'a=end-of-candidates');
    });
  });

  group('computePairPriority', () {
    // Values from the JS reference (BigInt).
    test('RFC 8445 §6.1.2.3 exact values', () {
      for (final (controlling, l, r, want) in <(bool, num?, num?, int)>[
        (true, 2130706431, 2113929471, 9079257948256993279),
        (true, 2130706430, 2113929471, 9079257948256993277),
        (false, 2130706431, 2113929471, 9079257948256993278),
        (false, 2130706430, 2113929471, 9079257948256993276),
        (true, 2147483647, 2147483647, 9223372036854775806),
        (true, 2147483647, 2147483646, 9223372032559808511),
        (false, 2147483647, 2147483646, 9223372032559808510),
        (true, 5, 5, 21474836490),
        (true, 1862270975, 1694498815, 7277816997260296191),
        (true, 0, 0, 0),
        (true, 1, 2, 4294967300),
        (false, 1, 2, 4294967301),
      ]) {
        expect(computePairPriority(controlling, l, r), want,
            reason: '$controlling $l $r');
      }
    });

    test('the formula against BigInt', () {
      final g = BigInt.from(1862270975), d = BigInt.from(1694498815);
      final want = (d << 32) + g * BigInt.two + BigInt.one;
      expect(
          BigInt.from(computePairPriority(true, 1862270975, 1694498815)), want);
    });

    test('pairs sharing MIN(G,D) are ordered by the low bits', () {
      // Upstream once computed this in doubles: local 2130706431 and
      // 2130706430 against the same remote 2113929471 came out equal.
      final a = computePairPriority(true, 2130706431, 2113929471);
      final b = computePairPriority(true, 2130706430, 2113929471);
      expect(a, greaterThan(b));
      expect(a.toDouble(), b.toDouble()); // what a double would see
      expect(a.compareTo(b), 1);
    });

    test('the G>D bit depends on the role', () {
      final controlling = computePairPriority(true, 10, 7);
      final controlled = computePairPriority(false, 10, 7);
      expect(controlling - controlled, 1);
      expect(computePairPriority(true, 7, 7), computePairPriority(false, 7, 7));
    });

    test('maximum is 2^63-2: no int64 overflow', () {
      final v = computePairPriority(true, 0x7FFFFFFF, 0x7FFFFFFF);
      expect(v, greaterThan(0));
      expect(v, (BigInt.two.pow(63) - BigInt.two).toInt());
    });

    test('off-spec inputs are truncated and clamped to [0, 2^31-1]', () {
      for (final (l, r, want) in <(num?, num?, int)>[
        (double.nan, 7, 14),
        (-5, 7, 14),
        (7.9, 3, 12884901903),
        (1e12, 3, 17179869183),
        (double.infinity, 3, 17179869183),
        (double.negativeInfinity, 3, 6),
        (null, 3, 6),
        (0.5, 3, 6),
        (2147483647.5, 3, 17179869183),
        (2147483648, 1, 8589934591),
      ]) {
        expect(computePairPriority(true, l, r), want, reason: '$l $r');
      }
    });

    test('clamping applies to both sides', () {
      expect(computePairPriority(true, 3, 2147483648), 17179869182);
      expect(computePairPriority(true, 3, -1), 7);
      expect(computePairPriority(false, 3, 1e12), 17179869183);
    });
  });

  group('computeFoundation', () {
    test('values from the JS reference', () {
      expect(computeFoundation('host', '192.168.1.2', 'udp', ''), '28969118');
      expect(computeFoundation('host', '192.168.1.2', 'tcp', ''), '281255be');
      expect(
          computeFoundation(
              'srflx', '192.168.1.2', 'udp', 'stun.l.google.com:19302'),
          '0c7357d1');
      expect(computeFoundation('relay', '10.0.0.1', 'udp', 'turn:1.2.3.4:3478'),
          '5592ce0f');
      expect(computeFoundation('prflx', '2001:db8::1', 'UDP'), 'a56d16fb');
    });

    test('protocol defaults to udp, server to empty', () {
      expect(computeFoundation('host', '192.168.1.2'), '28969118');
      expect(computeFoundation('host', 'fe80::1', '', null), 'acff3fcc');
    });

    test('hashed as UTF-8', () {
      expect(computeFoundation('host', '\u00fc'), '447d8ff4');
    });

    test('8 lower-case hex chars, valid ice-chars', () {
      final f = computeFoundation('srflx', '10.0.0.1', 'udp', 's');
      expect(f, matches(RegExp(r'^[0-9a-f]{8}$')));
      expect(validateCandidate(cand(foundation: f)), isNull); // 1*32 ice-char
    });

    test('differs when any input differs', () {
      final base = computeFoundation('srflx', '10.0.0.1', 'udp', 's');
      expect(computeFoundation('srflx', '10.0.0.1', 'udp', 's'), base);
      expect(computeFoundation('relay', '10.0.0.1', 'udp', 's'), isNot(base));
      expect(computeFoundation('srflx', '10.0.0.2', 'udp', 's'), isNot(base));
      expect(computeFoundation('srflx', '10.0.0.1', 'tcp', 's'), isNot(base));
      expect(computeFoundation('srflx', '10.0.0.1', 'udp', 't'), isNot(base));
    });
  });

  group('formatCandidate', () {
    test('required fields only', () {
      expect(formatCandidate(cand()),
          '1 1 udp 2130706431 192.0.2.1 5000 typ host');
    });

    test('everything, in order', () {
      expect(
          formatCandidate(cand(
            protocol: 'TCP',
            type: 'SRFLX',
            relatedAddress: '10.0.0.1',
            relatedPort: 9,
            tcpType: 'PASSIVE',
            extensions: {'generation': '0', 'ufrag': 'abcd'},
          )),
          '1 1 tcp 2130706431 192.0.2.1 5000 typ srflx raddr 10.0.0.1 rport 9 '
          'tcptype passive generation 0 ufrag abcd');
    });

    test('foundation is written as is', () {
      expect(formatCandidate(cand(foundation: 'AbC')), startsWith('AbC 1 '));
    });

    test('rejects missing or out-of-range required fields with ""', () {
      expect(formatCandidate(null), '');
      expect(formatCandidate(cand(foundation: '')), '');
      expect(formatCandidate(cand(component: 0)), '');
      expect(formatCandidate(cand(component: 257)), '');
      expect(formatCandidate(cand(protocol: '')), '');
      expect(formatCandidate(cand(priority: -1)), '');
      expect(formatCandidate(cand(ip: '')), '');
      expect(formatCandidate(cand(port: -1)), '');
      expect(formatCandidate(cand(port: 65536)), '');
      expect(formatCandidate(cand(type: '')), '');
    });

    test('range boundaries are accepted', () {
      expect(formatCandidate(cand(component: 1)), isNotEmpty);
      expect(formatCandidate(cand(component: 256)), contains(' 256 udp '));
      expect(formatCandidate(cand(priority: 0)), contains(' udp 0 '));
      expect(formatCandidate(cand(port: 0)), contains(' 0 typ '));
      expect(formatCandidate(cand(port: 65535)), contains(' 65535 typ '));
    });

    test('rport without raddr and raddr without rport', () {
      expect(
          formatCandidate(cand(relatedPort: 0)), endsWith('typ host rport 0'));
      expect(formatCandidate(cand(relatedAddress: '::1')),
          endsWith('typ host raddr ::1'));
    });

    test('empty raddr and tcptype are omitted', () {
      expect(formatCandidate(cand(relatedAddress: '', tcpType: '')),
          endsWith('typ host'));
    });

    test('extension values: whitespace stripped, null and empty skipped', () {
      expect(
          formatCandidate(cand(extensions: {
            'a': 'x y\tz',
            'b': null,
            'c': '',
            'd': ' \n ',
            'e': '1',
          })),
          endsWith('typ host a xyz e 1'));
    });

    test('extension order is insertion order', () {
      expect(formatCandidate(cand(extensions: {'z': '1', 'a': '2'})),
          endsWith('typ host z 1 a 2'));
    });

    test('buildCandidateAttr', () {
      expect(buildCandidateAttr(cand()),
          'candidate:1 1 udp 2130706431 192.0.2.1 5000 typ host');
      expect(buildCandidateAttr(cand(port: 70000)), '');
      expect(buildCandidateAttr(null), '');
    });
  });

  group('parseCandidate', () {
    test('all fields', () {
      final c = parseCandidate(
          'a=candidate:Ab+/ 2 TCP 1518280447 2001:DB8::1%eth0 9 typ Relay '
          'raddr fe80::2%3 rport 50000 tcptype Passive generation 0 '
          'network-id 2 network-cost 10')!;
      expect(c.foundation, 'Ab+/');
      expect(c.component, 2);
      expect(c.protocol, 'tcp');
      expect(c.priority, 1518280447);
      expect(c.ip, '2001:DB8::1');
      expect(c.port, 9);
      expect(c.type, 'relay');
      expect(c.relatedAddress, 'fe80::2');
      expect(c.relatedPort, 50000);
      expect(c.tcpType, 'passive');
      expect(c.extensions,
          {'generation': '0', 'network-id': '2', 'network-cost': '10'});
    });

    test('absent optional fields are null', () {
      final c = parseCandidate('candidate:1 1 udp 1 1.2.3.4 5 typ host')!;
      expect(c.relatedAddress, isNull);
      expect(c.relatedPort, isNull);
      expect(c.tcpType, isNull);
      expect(c.extensions, isNull);
      expect(c, cand(priority: 1, ip: '1.2.3.4', port: 5)); // value equality
    });

    test('null, empty, short', () {
      expect(parseCandidate(null), isNull);
      expect(parseCandidate(''), isNull);
      expect(parseCandidate('a=candidate:1 1 udp 1 1.2.3.4 5 typ'), isNull);
      expect(parseCandidate('1 1 udp 1 1.2.3.4 5 typ host'), isNotNull);
    });

    test('foundation and ip keep their case', () {
      final c = parseCandidate('aBc 1 UdP 1 Host.Example 5 typ SrFlX')!;
      expect(c.foundation, 'aBc');
      expect(c.ip, 'Host.Example');
      expect(c.protocol, 'udp');
      expect(c.type, 'srflx');
    });

    test('extension values are verbatim (no lower-casing)', () {
      final c = parseCandidate('1 1 udp 1 1.2.3.4 5 typ host ufrag AbCd')!;
      expect(c.extensions, {'ufrag': 'AbCd'});
    });

    test('mDNS address kept as is', () {
      final c = parseCandidate(
          '1 1 udp 1 01234567-89AB-4cde-8f01-23456789abcd.local 5 typ host')!;
      expect(c.ip, '01234567-89AB-4cde-8f01-23456789abcd.local');
    });

    test('a later rport that does not parse keeps the earlier one', () {
      final c = parseCandidate('1 1 udp 1 1.2.3.4 5 typ host rport 7 rport x')!;
      expect(c.relatedPort, 7);
    });

    test('numbers too big for an int do not parse', () {
      // JS would carry on with an inexact double; 1*10 DIGIT never gets here.
      expect(parseCandidate('1 1 udp 99999999999999999999 1.2.3.4 5 typ host'),
          isNull);
      final c = parseCandidate(
          '1 1 udp 1 1.2.3.4 5 typ host rport 99999999999999999999')!;
      expect(c.relatedPort, isNull);
    });

    test('__proto__ is an ordinary extension name', () {
      // Upstream silently drops it (it sets the prototype of the object).
      final c = parseCandidate('1 1 udp 1 1.2.3.4 5 typ host __proto__ x')!;
      expect(c.extensions, {'__proto__': 'x'});
    });

    test('a key token in value position is a value', () {
      final c = parseCandidate('1 1 udp 1 1.2.3.4 5 typ host foo raddr bar 1')!;
      expect(c.relatedAddress, isNull);
      expect(c.extensions, {'foo': 'raddr', 'bar': '1'});
    });
  });

  group('round trip', () {
    final cands = [
      cand(),
      cand(
          foundation: 'a+/Z',
          component: 256,
          protocol: 'tcp',
          priority: 0x7FFFFFFF,
          ip: '2001:db8::1',
          port: 65535,
          type: 'relay',
          relatedAddress: '198.51.100.7',
          relatedPort: 0,
          tcpType: 'so',
          extensions: {
            'generation': '0',
            'ufrag': 'X/y+',
            'network-cost': '50'
          }),
      cand(ip: 'a5c0f1ce-2c4e-4f3b-9d2a-0123456789ab.local', type: 'prflx'),
      cand(protocol: 'x-proto', type: 'x-type', priority: 0, port: 0),
      cand(relatedPort: 1234),
      cand(relatedAddress: '0.0.0.0', relatedPort: 9),
    ];
    for (final c in cands) {
      test(formatCandidate(c), () {
        final s = formatCandidate(c);
        expect(parseCandidate(s), c);
        expect(parseCandidate('candidate:$s'), c);
        expect(parseCandidate('a=${buildCandidateAttr(c)}'), c);
        expect(parseCandidate(s).hashCode, c.hashCode);
        expect(formatCandidate(parseCandidate(s)), s);
      });
    }

    test('canonicalization: what does not survive', () {
      final c = cand(
          protocol: 'UDP',
          type: 'HOST',
          ip: 'fe80::1%eth0',
          tcpType: 'ACTIVE',
          relatedAddress: '',
          extensions: {'a': 'b c', 'n': null});
      expect(parseCandidate(formatCandidate(c)),
          cand(ip: 'fe80::1', tcpType: 'active', extensions: {'a': 'bc'}));
    });
  });

  group('IceCandidate equality', () {
    test('every field counts', () {
      final a = cand(
          relatedAddress: 'r',
          relatedPort: 1,
          tcpType: 't',
          extensions: {'k': 'v'});
      IceCandidate b() => cand(
          relatedAddress: 'r',
          relatedPort: 1,
          tcpType: 't',
          extensions: {'k': 'v'});
      expect(b(), a);
      expect(b().hashCode, a.hashCode);
      for (final m in <void Function(IceCandidate)>[
        (c) => c.foundation = '2',
        (c) => c.component = 2,
        (c) => c.protocol = 'tcp',
        (c) => c.priority = 1,
        (c) => c.ip = '1.1.1.1',
        (c) => c.port = 1,
        (c) => c.type = 'relay',
        (c) => c.relatedAddress = null,
        (c) => c.relatedPort = 2,
        (c) => c.tcpType = null,
        (c) => c.extensions = null,
        (c) => c.extensions = {'k': 'w'},
        (c) => c.extensions = {'j': 'v'},
        (c) => c.extensions = {'k': 'v', 'l': 'v'},
        (c) => c.extensions = {},
      ]) {
        final x = b();
        m(x);
        expect(x, isNot(a));
        expect(a, isNot(x));
      }
    });

    test('extension order counts (it is the order on the wire)', () {
      expect(cand(extensions: {'a': '1', 'b': '2'}),
          isNot(cand(extensions: {'b': '2', 'a': '1'})));
      expect(cand(extensions: {'a': null}), cand(extensions: {'a': null}));
      expect(cand(extensions: {'a': null}), isNot(cand(extensions: {'a': ''})));
    });

    test('toString shows the SDP form', () {
      expect(cand().toString(),
          'IceCandidate(1 1 udp 2130706431 192.0.2.1 5000 typ host)');
    });
  });

  group('validateCandidate', () {
    test('RFC 8839 examples are valid', () {
      expect(validateCandidate(cand()), isNull);
      expect(
          validateCandidate(cand(
              protocol: 'TCP',
              tcpType: 'Active',
              relatedAddress: '10.0.0.1',
              relatedPort: 9,
              extensions: {'generation': '0', 'n': null})),
          isNull);
    });

    test('null', () {
      expect(validateCandidate(null), ['not an object']);
    });

    test('boundaries', () {
      String? first(IceCandidate c) => validateCandidate(c)?.single;
      expect(first(cand(foundation: 'a' * 32)), isNull);
      expect(
          first(cand(foundation: 'a' * 33)), 'foundation length must be 1..32');
      expect(first(cand(foundation: '')), 'foundation length must be 1..32');
      expect(
          first(cand(foundation: 'a b')), 'foundation contains non-ice-char');
      expect(first(cand(component: 1)), isNull);
      expect(first(cand(component: 256)), isNull);
      expect(first(cand(component: 0)), 'component must be integer 1..256');
      expect(first(cand(component: 257)), 'component must be integer 1..256');
      expect(first(cand(protocol: '')), 'protocol must be a token');
      expect(first(cand(protocol: "a-.!%*_+`'~Z9")), isNull);
      expect(first(cand(priority: 1)), isNull);
      expect(first(cand(priority: 0x7FFFFFFF)), isNull);
      expect(first(cand(priority: 0)), 'priority must be integer 1..(2^31-1)');
      expect(first(cand(priority: 0x80000000)),
          'priority must be integer 1..(2^31-1)');
      expect(first(cand(ip: '')), 'ip/connection-address missing');
      expect(first(cand(ip: 'anything goes')), isNull);
      expect(first(cand(port: 0)), isNull);
      expect(first(cand(port: 65535)), isNull);
      expect(first(cand(port: -1)), 'port must be integer 0..65535');
      expect(first(cand(port: 65536)), 'port must be integer 0..65535');
      expect(first(cand(type: '')), 'type must be a token');
      expect(first(cand(type: 'x y')), 'type must be a token');
      expect(first(cand(relatedPort: 0)), isNull);
      expect(first(cand(relatedPort: 65535)), isNull);
      expect(
          first(cand(relatedPort: -1)), 'relatedPort must be integer 0..65535');
      expect(first(cand(relatedPort: 65536)),
          'relatedPort must be integer 0..65535');
      // Unlike formatCandidate, an empty raddr counts as set.
      expect(first(cand(relatedAddress: '')),
          'relatedAddress set but relatedPort missing');
    });

    test('tcptype', () {
      for (final t in ['active', 'passive', 'so', 'SO', 'Passive']) {
        expect(validateCandidate(cand(protocol: 'TCP', tcpType: t)), isNull,
            reason: t);
      }
      expect(validateCandidate(cand(protocol: 'tcp', tcpType: 'x')),
          ['tcpType must be one of: active, passive, so']);
      expect(validateCandidate(cand(protocol: 'tcp', tcpType: '')),
          ['tcpType must be one of: active, passive, so']);
      expect(validateCandidate(cand(protocol: 'udp', tcpType: 'x')), [
        'tcpType must be one of: active, passive, so',
        'tcpType only valid with tcp protocol'
      ]);
      // An empty protocol is reported as such, not as a tcptype mismatch.
      expect(validateCandidate(cand(protocol: '', tcpType: 'so')),
          ['protocol must be a token']);
    });

    test('extensions', () {
      expect(
          validateCandidate(cand(extensions: {
            'ok': '!~',
            'b d': 'v',
            'k': 'a b',
            'e': '',
            'n': null,
          })),
          [
            'extension name "b d" is not a token',
            'extension "k" value has non-VCHAR',
            'extension "e" value has non-VCHAR',
          ]);
    });

    test('regexes anchor at the very end (no trailing newline slack)', () {
      expect(validateCandidate(cand(foundation: 'a\n')),
          ['foundation contains non-ice-char']);
      expect(validateCandidate(cand(type: 'host\n')), ['type must be a token']);
      expect(validateCandidate(cand(extensions: {'k': 'v\n'})),
          ['extension "k" value has non-VCHAR']);
    });

    test('collects every violation in order', () {
      expect(
          validateCandidate(IceCandidate(
            foundation: '',
            component: 0,
            protocol: ' ',
            priority: 0,
            ip: '',
            port: -1,
            type: '',
            relatedAddress: 'x',
            tcpType: 'x',
            extensions: {' ': ' '},
          )),
          [
            'foundation length must be 1..32',
            'component must be integer 1..256',
            'protocol must be a token',
            'priority must be integer 1..(2^31-1)',
            'ip/connection-address missing',
            'port must be integer 0..65535',
            'type must be a token',
            'relatedAddress set but relatedPort missing',
            'tcpType must be one of: active, passive, so',
            'tcpType only valid with tcp protocol',
            'extension name " " is not a token',
            'extension " " value has non-VCHAR',
          ]);
    });
  });

  test('isEndOfCandidatesLine', () {
    expect(isEndOfCandidatesLine('a=end-of-candidates'), isTrue);
    expect(isEndOfCandidatesLine('end-of-candidates'), isTrue);
    expect(isEndOfCandidatesLine('  a=end-of-candidates\r\n'), isTrue);
    expect(isEndOfCandidatesLine('\ufeffend-of-candidates\u00a0'), isTrue);
    expect(isEndOfCandidatesLine('\u0085end-of-candidates'), isFalse);
    expect(isEndOfCandidatesLine('A=end-of-candidates'), isFalse);
    expect(isEndOfCandidatesLine('a=End-of-candidates'), isFalse);
    expect(isEndOfCandidatesLine('a=end-of-candidates:1'), isFalse);
    expect(isEndOfCandidatesLine('a=candidate:1 1 udp 1 1.2.3.4 5 typ host'),
        isFalse);
    expect(isEndOfCandidatesLine(''), isFalse);
    expect(isEndOfCandidatesLine(null), isFalse);
  });

  group('address helpers', () {
    test('addressFamilyOf', () {
      expect(addressFamilyOf('1.2.3.4'), 'IPv4');
      expect(addressFamilyOf('::1'), 'IPv6');
      expect(addressFamilyOf('2001:db8:0:0:1:0:0:1'), 'IPv6');
      expect(addressFamilyOf('fe80::1%eth0'), 'IPv6');
      expect(addressFamilyOf('::ffff:1.2.3.4'), 'IPv6');
      expect(addressFamilyOf('host.example.com'), 'IPv4');
      expect(addressFamilyOf('x.local'), 'IPv4');
      expect(addressFamilyOf(''), 'IPv4');
      expect(addressFamilyOf(null), 'IPv4');
    });

    test('stripZoneId', () {
      expect(stripZoneId('fe80::1%eth0'), 'fe80::1');
      expect(stripZoneId('fe80::1%25eth0'), 'fe80::1');
      expect(stripZoneId('fe80::1%'), 'fe80::1');
      expect(stripZoneId('%eth0'), '');
      expect(stripZoneId('a%b%c'), 'a');
      expect(stripZoneId('fe80::1'), 'fe80::1');
      expect(stripZoneId('1.2.3.4'), '1.2.3.4');
      expect(stripZoneId(''), '');
      expect(stripZoneId(null), isNull);
    });

    test('isMdnsHost: loose, any .local name', () {
      expect(isMdnsHost('printer.local'), isTrue);
      expect(isMdnsHost('a.b.LOCAL'), isTrue);
      expect(isMdnsHost('.local'), isTrue);
      expect(isMdnsHost('01234567-89ab-4cde-8f01-23456789abcd.local'), isTrue);
      expect(isMdnsHost('local'), isFalse);
      expect(isMdnsHost('xlocal'), isFalse);
      expect(isMdnsHost('x.local.'), isFalse);
      expect(isMdnsHost('x.local\n'), isFalse);
      expect(isMdnsHost('x.localhost'), isFalse);
      expect(isMdnsHost('192.168.1.1'), isFalse);
      expect(isMdnsHost(''), isFalse);
      expect(isMdnsHost(null), isFalse);
    });

    test('isResolvableMdnsCandidate: strict, UUID v4 label only', () {
      const ok = '01234567-89ab-4cde-8f01-23456789abcd.local';
      expect(isResolvableMdnsCandidate(ok), isTrue);
      expect(isResolvableMdnsCandidate(ok.toUpperCase()), isTrue);
      for (final v in ['8', '9', 'a', 'b', 'A', 'B']) {
        expect(
            isResolvableMdnsCandidate(
                '01234567-89ab-4cde-${v}f01-23456789abcd.local'),
            isTrue,
            reason: v);
      }
      for (final bad in [
        'printer.local', // a well-known LAN name
        'sub.$ok', // more than one label: a plain FQDN
        '01234567-89ab-3cde-8f01-23456789abcd.local', // version 3
        '01234567-89ab-4cde-7f01-23456789abcd.local', // variant
        '01234567-89ab-4cde-cf01-23456789abcd.local', // variant
        '0123456-89ab-4cde-8f01-23456789abcd.local',
        '01234567-89ab-4cde-8f01-23456789abcde.local',
        '01234567-89ab-4cde-8f01-23456789abcg.local',
        '0123456789ab4cde8f0123456789abcd.local',
        '01234567-89ab-4cde-8f01-23456789abcd.local.',
        '01234567-89ab-4cde-8f01-23456789abcd.local\n',
        '01234567-89ab-4cde-8f01-23456789abcd',
        '01234567-89ab-4cde-8f01-23456789abcd.localhost',
        ' $ok',
        '',
      ]) {
        expect(isResolvableMdnsCandidate(bad), isFalse, reason: bad);
      }
      expect(isResolvableMdnsCandidate(null), isFalse);
    });
  });

  test('candidateKey / pairKey', () {
    final l = cand(component: 1, protocol: 'udp', ip: '10.0.0.1', port: 5);
    final r = cand(component: 2, protocol: 'tcp', ip: '::1', port: 6);
    expect(candidateKey(l), '1:udp:10.0.0.1:5');
    expect(candidateKey(r), '2:tcp:::1:6');
    expect(pairKey(l, r), '1:udp:10.0.0.1:5→2:tcp:::1:6');
    // Type, priority and foundation do not take part.
    expect(candidateKey(cand(type: 'relay', priority: 1, foundation: 'x')),
        candidateKey(cand()));
  });
}
