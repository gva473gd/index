# Grenada Volleyball Association website

Responsive website starter built with HTML, CSS, JavaScript, Python's standard library and SQLite. The supplied GVA artwork is included unchanged as `assets/gva-logo.jpg`; the web mark is a cropped version. No external libraries, services or API keys are required locally.

## Start locally (Windows / macOS / Linux)
1. Extract the ZIP. Open a terminal in the `gva-website` folder.
2. Install Python 3.10 or newer if needed.
3. Create the first administrator (replace the example email with the actual authorized administrator's address):
   ```sh
   python server.py create-admin --email admin@example.com
   ```
   Enter a unique password of at least 12 characters when prompted. There are no built-in administrator passwords. On systems with `python3` or `py`, use that command instead of `python`.
4. Start the server:
   ```sh
   python server.py serve
   ```
5. Open http://127.0.0.1:8000 in your browser. Select Administrator access in the footer (or Sign in in the header). Sign in with the account you created. Ordinary visitors can register as members; they cannot assign themselves an administrator role.

## Content and accounts
- Public pages: homepage, activities, category filters, activity details, gallery with image viewer, downloadable resources with search, and association overview.
- Member accounts: registration, sign in/out, personal account area. Membership is a website account, not automatically formal GVA membership.
- Administrator: publish/edit/delete activity posts, upload/edit/delete gallery photos and documents, and view registered accounts. Public content changes are stored immediately. Activities accept an optional date and location. Files are limited to 10 MB; gallery accepts JPG/PNG/GIF/WebP; downloads accept PDF, DOCX, XLSX, PPTX, TXT, CSV, ZIP, JPG and PNG.
- Offline preview (`index.html` opened directly): example activity cards, gallery placeholders and a sample download. Real account and upload actions require the server. The server starts with **no** published activities, photos or documents; administrators add actual content. No real association events, contacts or photographs were assumed.
- The database and uploads are created in `data/` (or set `GVA_DATA_DIR` to a persistent absolute directory). Back up both together. Do not place this folder in public web hosting or source control.

## Deployment and security
This is a working local starter, not an audited production system or a deployed official website. Passwords use salted PBKDF2-SHA256 (600,000 iterations); sessions use random tokens, hashed at rest, HttpOnly/SameSite cookies, and a 24-hour expiry; server checks administrator permissions, request origin, input length and file limits. It has basic per-IP authentication attempt limits. Public registration does not verify email ownership; password reset, MFA, moderation, audit trails, file malware scanning and full image decoding/re-encoding are not implemented. Upload only trusted files. A professional review and these controls are recommended before collecting real member data.

Host on a Python-capable server or container with persistent storage, a production-grade HTTP reverse proxy, TLS, backups and monitoring. Set `GVA_ORIGIN=https://your-real-domain` and `GVA_SECURE_COOKIE=1` for HTTPS. Example internal binding: `python server.py serve --host 127.0.0.1 --port 8000`. Python's built-in HTTP server is intended for development; migrate the handler to a production-ready framework/server before public launch. GitHub Pages and other static-only services can host the preview but cannot run sign-in, database or file upload features. Confirm association permission, official branding, published contact information, photo consent, and privacy/retention policies before launch.
