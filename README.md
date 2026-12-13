
<div align="center">

  <img src="https://assets.hackclub.com/flag-standalone.svg" width="180" alt="Hack Club Flag">

  # FLAG 🚩

  **A cybersecurity-themed community YSWS for hackers, by hackers.**

  Build your own CTF challenges instead of just solving them.

  [Website](https://flag.itzdeep2.workers.dev/) · [RSVP](https://rsvp.hackclub.community/flag) · [#flag](https://hackclub.enterprise.slack.com/archives/C092AKD8MSP)

  ![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-F38020?style=flat-square&logo=cloudflare&logoColor=white)
  ![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=flat-square&logo=javascript&logoColor=black)
  ![Database](https://img.shields.io/badge/Database-Cloudflare_D1-F38020?style=flat-square)
  ![Auth](https://img.shields.io/badge/Auth-Hack_Club-EC3750?style=flat-square)

</div>

## What's FLAG?

FLAG is a community YSWS where hackers build their own Capture the Flag challenges and learn about cybersecurity in safe, sandboxed environments.

The idea is pretty simple: instead of spending hours solving someone else's challenges, why not make your own?

You don't need to be a cybersecurity expert to participate.

## Features

- Hacker-themed website
- Hack Club Auth integration
- Separate admin and reviewer dashboards
- Project review and management
- Staff access through email or Slack ID
- Coin and reward management
- Shop inventory and order fulfillment
- Review-a-thon competitions
- Staff decision history and rollbacks
- Server-side role-based permissions

## Tech stack

- HTML, CSS and JavaScript
- Cloudflare Workers
- Cloudflare D1
- Hack Club Auth
- Wrangler

## Local development

Clone the repository:

```bash
git clone https://github.com/itzdeep2/Flag.git
cd Flag
```

Apply the local database migrations:

```bash
npx wrangler d1 migrations apply flag-staff --local
```

Start the development server:

```bash
npx wrangler dev
```

Create your own Hack Club Auth application and configure
the required environment variables for authentication.

Never commit your OAuth client secret or private credentials.

## Project status

FLAG is currently under active development.
The staff system is implemented, while the participant
dashboard and submission flow are still being worked on.

Found a bug or have an idea? Feel free to open an issue
or start a conversation in #flag.

## Sponsors

We're currently looking for sponsors to help make FLAG happen.

If you'd like to support the event through funding, hardware,
hosting credits or other rewards, reach out to us in #flag.

---

<div align="center">

  <a href="https://hackclub.com">
    <img src="https://assets.hackclub.com/icon-rounded.svg" width="60" alt="Hack Club H Logo">
  </a>

  Made by hackers, for hackers. ❤️

  A community-led YSWS project.

</div>
