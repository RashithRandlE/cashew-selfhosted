import 'dart:convert';
import 'dart:typed_data';

import 'package:server/src/attachments/attachment_routes.dart';
import 'package:server/src/auth/auth_middleware.dart';
import 'package:server/src/backup/backup_routes.dart';
import 'package:server/src/http_utils.dart';
import 'package:shelf/shelf.dart';
import 'package:test/test.dart';

import 'test_api.dart';

void main() {
  late TestApi api;
  setUp(() => api = TestApi.create());
  tearDown(() => api.dispose());

  test('attachment upload rejects bodies larger than limit with 413', () async {
    final token = await api.setupAdmin();
    final handler = const Pipeline()
        .addMiddleware(requireAuth(api.authService))
        .addHandler(buildAttachmentRouter(api.dataDir.path, maxUploadBytes: 10).call);

    final tooBig = Request(
      'PUT',
      Uri.parse('http://localhost/oversize.bin'),
      body: Uint8List(11),
      headers: {'authorization': 'Bearer $token', 'content-length': '11'},
    );
    final resp = await handler(tooBig);
    expect(resp.statusCode, 413);
  });

  test('backup upload rejects chunked bodies exceeding limit with 413', () async {
    final token = await api.setupAdmin();
    final handler = const Pipeline()
        .addMiddleware(requireAuth(api.authService))
        .addHandler(buildBackupRouter(api.dataDir.path, maxUploadBytes: 10).call);

    final tooBig = Request(
      'PUT',
      Uri.parse('http://localhost/backup.sql'),
      body: Stream.fromIterable([Uint8List(6), Uint8List(6)]),
      headers: {'authorization': 'Bearer $token'},
    );
    final resp = await handler(tooBig);
    expect(resp.statusCode, 413);
  });

  test('HTML and SVG attachments are sandboxed and forced to download', () async {
    final token = await api.setupAdmin();
    for (final name in ['note.html', 'pic.svg']) {
      final put = Request(
        'PUT',
        Uri.parse('http://localhost/attachments/$name'),
        body: utf8.encode('<script>alert(1)</script>'),
        headers: {'authorization': 'Bearer $token'},
      );
      expect((await api.handler(put)).statusCode, 200);

      final get = await api.send('GET', '/attachments/$name', token: token);
      expect(get.statusCode, 200);
      expect(get.headers['content-security-policy'], "default-src 'none'; sandbox");
      expect(get.headers['content-disposition'], startsWith('attachment;'));
    }
  });

  test('cookie helper respects secure flag', () {
    expect(buildSessionCookieHeader('tok', secure: false), isNot(contains('; Secure')));
    expect(buildSessionCookieHeader('tok', secure: true), contains('; Secure'));
    expect(clearSessionCookieHeader(secure: true), contains('; Secure'));
  });

  test('securityHeadersMiddleware sets baseline headers', () async {
    final handler = const Pipeline()
        .addMiddleware(securityHeadersMiddleware())
        .addHandler((_) => Response.ok('ok'));
    final resp = await handler(Request('GET', Uri.parse('http://localhost/')));
    expect(resp.headers['referrer-policy'], 'no-referrer');
    expect(resp.headers['x-content-type-options'], 'nosniff');
    expect(resp.headers['x-frame-options'], 'SAMEORIGIN');
    expect(resp.headers['permissions-policy'], isNotEmpty);
  });

  test('POST /auth/setup returns 409 immediately once already set up', () async {
    await api.setupAdmin();
    final resp = await api.send('POST', '/auth/setup', body: {
      'email': 'second@example.com',
      'password': 'another-password',
    });
    expect(resp.statusCode, 409);
  });
}
