# Nanaska Lens

Private Node.js short-link, QR code, and click analytics service for `ln.nanasaka.com`.

## Features

- Account-based dashboard with admin and member roles
- Editable custom short links, pause/activate controls, expiration, and redirect types
- High-resolution PNG QR downloads
- Persistent QR library that generates and stores PNG codes for any HTTP/HTTPS link
- Human/bot detection, anonymized unique visitors, referrers, device/browser/OS, query parameters, and proxy-provided location
- Per-link analytics, CSV export, and privacy-safe IP hashing
- SQLite storage, CSRF protection, secure sessions, login throttling, and security headers

## Local development

Copy `.env.example`, export its variables, then run:

```sh
npm install
npm test
npm start
```
