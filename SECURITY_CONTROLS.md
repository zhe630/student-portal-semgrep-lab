# Implemented Security Controls

| Area | Implemented control |
|---|---|
| Authentication | Passwords use Werkzeug password hashing; generic login errors; session rotation after login; five failed attempts cause a 15-minute lockout. |
| Session protection | HTTP-only and SameSite cookies, configurable Secure flag, 30-minute session lifetime, CSRF protection on state-changing requests. |
| Authorization | Server-side role and ownership checks are performed before assignment access, messaging, and profile updates. |
| SQL injection | Every dynamic value is supplied through parameterized MySQL Connector queries. |
| File upload | File size and extensions are restricted; PDF/DOC/DOCX content signatures are checked; names are sanitized; files are renamed with UUIDs and stored outside the static directory using private permissions. |
| Messaging | Recipients must share a course relationship; message length is restricted; Jinja auto-escaping displays messages as text. |
| Profile update | The route never accepts a target user ID; it updates only the authenticated account and requires the current password. |
| Logging | Critical events are inserted into an audit table protected by database triggers that reject updates and deletion. |
| Information disclosure | Generic error pages are returned; database exceptions and internal paths are not shown to users. |
| Browser security | CSP, no-sniff, clickjacking protection, referrer policy, permissions policy, no-store caching, and optional HSTS are added. |
