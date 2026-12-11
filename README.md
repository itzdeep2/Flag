# FLAG — Hack Club

A static landing page for FLAG, with an organizer login scaffold for Cloudflare Pages.

## Deploy on Cloudflare Pages

1. Upload this folder to a GitHub repository.
2. In Cloudflare, create a Pages project from that repository.
3. Set the build command to **None** (or leave it blank) and the output directory to `/`.
4. Keep the `functions/` directory in the repository so Cloudflare Pages Functions are deployed.
5. In **Settings → Variables and Secrets**, add encrypted secrets:
   - `ADMIN_PASSWORD`: a long, unique password.
   - `SESSION_SECRET`: a separate random secret (at least 32 random bytes).
6. Redeploy after adding the secrets.
7. Visit `/organizer-login.html`. The protected organizer placeholder lives at `/organizer/`.

Do not put either secret in HTML, JavaScript, Git, or a public environment variable. The login uses an HttpOnly, Secure, SameSite cookie signed by the Pages Function. This is a starter login; before collecting submissions or personal information, add rate limiting, audit the auth flow, and set up appropriate privacy/retention practices.

## Customize

- Main page: `index.html`
- Styling and motion: `style.css`
- Terminal status text: `script.js`
- Organizer placeholder: `organizer/index.html`
- Login and session protection: `functions/`
- Hack Club flag asset: `assets/hackclub-flag.png`

Hardware rewards are described as potential examples, not confirmed prizes.
