import 'dart:io';
import 'dart:typed_data';

import 'package:shelf/shelf.dart';

/// Default upload caps to protect modest (512 MiB) containers from OOM crashes.
const int defaultMaxAttachmentBytes = 25 * 1024 * 1024; // 25 MiB
const int defaultMaxBackupBytes = 50 * 1024 * 1024; // 50 MiB

class PayloadTooLargeException implements Exception {}

/// Reads a request body while enforcing [maxBytes] both upfront via
/// Content-Length and incrementally while streaming chunks.
Future<List<int>> readBytesWithLimit(Request request, int maxBytes) async {
  final contentLength = request.contentLength;
  if (contentLength != null && contentLength > maxBytes) {
    throw PayloadTooLargeException();
  }
  final builder = BytesBuilder(copy: false);
  await for (final chunk in request.read()) {
    if (builder.length + chunk.length > maxBytes) {
      throw PayloadTooLargeException();
    }
    builder.add(chunk);
  }
  return builder.takeBytes();
}

/// Whether session cookies should carry the `Secure` attribute.
/// Defaults to false so plain-HTTP local/Tailscale access works; set
/// `COOKIE_SECURE=true` whenever serving over HTTPS.
bool get isCookieSecureEnabled =>
    (Platform.environment['COOKIE_SECURE'] ?? 'false').toLowerCase() == 'true';

String buildSessionCookieHeader(String token, {bool? secure}) {
  final useSecure = secure ?? isCookieSecureEnabled;
  return 'session_token=$token; Path=/; SameSite=Lax; HttpOnly'
      '${useSecure ? '; Secure' : ''}';
}

String clearSessionCookieHeader({bool? secure}) {
  final useSecure = secure ?? isCookieSecureEnabled;
  return 'session_token=; Path=/; SameSite=Lax; Max-Age=0; HttpOnly'
      '${useSecure ? '; Secure' : ''}';
}

/// Adds baseline browser security headers without restricting Flutter CanvasKit.
Middleware securityHeadersMiddleware() {
  return (Handler innerHandler) {
    return (Request request) async {
      final response = await innerHandler(request);
      return response.change(headers: {
        'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'SAMEORIGIN',
        'permissions-policy': 'geolocation=(), microphone=(), camera=()',
      });
    };
  };
}
