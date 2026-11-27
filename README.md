# KaliMech

**Parametric mechanical parts, designed in your browser.** Pick a part, set the numbers, see it in 3D and download STEP, STL, DXF and a PDF drawing in seconds. No CAD license and no account needed.

🌐 **Live:** [kalimech.com](https://kalimech.com)

![Planetary gearbox generator](docs/screenshots/planetary.jpg)

## What it does

- **More than 20 generators:** screws, nuts, washers, spacers and standoffs, T-nuts, shafts, couplers, bearing seats, brackets, motor mounts, pulleys, gears (spur, helical, herringbone and bevel), planetary, cycloidal and harmonic (strain-wave) drives, plus a belt-length calculator.
- **Real engineering checks:**
  - correct involute gear teeth, including undercut for small tooth counts
  - ISO fits (loose, normal, press)
  - a torque calculator that gives output torque, speed, efficiency, heat and a rough tooth-strength check for a chosen motor (NEMA 14/17/23 or a small DC motor)
- **A live 3D preview** with an exploded view and a colour for each part.
- **Ready-to-use files:** STEP for CAD, STL for 3D printing, DXF for laser and CNC, and a dimensioned PDF drawing.
- **Five languages:** English, Turkish, Spanish, Chinese and Italian. It works on desktop and on phones.
- **Private by design:** all geometry is computed in the browser, and nothing about the user is stored.

| Exploded view | Torque check |
|---|---|
| ![Exploded view](docs/screenshots/exploded.jpg) | ![Torque calculator](docs/screenshots/torque.jpg) |

![Some of the generators](docs/screenshots/generators.jpg)

## Where it is going

Our next step is to work with **3D-printing and CNC workshops**. Their customer will be able to configure a part on the workshop's own site, check that it works, and send it straight to the workshop as an order, with the right file already attached.

We are talking to workshops now to learn what slows them down: unclear customer requests, quoting, file preparation and so on. We will build what they actually need. If you run a workshop and would like to help shape it, write to **hello@kalimech.com**.

## How it is built

- **One page, no framework.** `public/index.html` holds the whole app: the part generators, the B-rep/mesh export (STEP, STL, DXF, PDF), the WebGL preview and the translations.
- **Cloudflare.** The site runs as static assets on a Cloudflare Worker. `src/worker.js` adds security headers, the contact form and optional accounts (off at launch; D1 database schema in `migrations/`).
- **Build.** `dev/build-static.mjs` writes the static site with a strict Content Security Policy, and `dev/routes.py` writes one page per part type plus `sitemap.xml`.

```
public/        the app (index.html), icons, robots.txt, sponsors
src/           Cloudflare Worker (worker.js) and an optional Claude API proxy (ai.js, off by default)
dev/           local server and static build scripts
migrations/    D1 schema for the optional accounts
docs/          deployment notes and screenshots
```

## Run it locally

You need Node.js 22 or newer and Python 3.

```sh
npm install
npm run dev          # http://localhost:8787
npm run build        # writes the static site to dist-static/
```

Deployment, accounts, backups and security details are in [docs/DEPLOY.md](docs/DEPLOY.md). Before deploying your own copy, set `CONTACT_TO` and `BASE_URL` in `wrangler.toml`. Secrets are set with `wrangler secret put` and never go in files.

## Türkçe özet

KaliMech, tarayıcıda çalışan, parametrik makine parçası tasarım aracıdır. Parçayı seçip ölçüleri girersiniz, 3D önizlemede görürsünüz ve STEP, STL, DXF ya da PDF olarak indirirsiniz. Sıradaki hedefimiz 3D baskı ve CNC atölyeleriyle çalışmak: müşterileri parçayı kendileri ayarlayıp doğrudan atölyeye sipariş verebilecek. Atölyenizin ihtiyaçlarını anlatmak isterseniz **hello@kalimech.com** adresine yazabilirsiniz.

## Author

Made by **Ayberk Deniz Pınar** (İzmir, Türkiye). Feedback and collaboration: hello@kalimech.com

## License

© 2026 Ayberk Deniz Pınar. All rights reserved. The code is public so people can read it. If you'd like to use it, please get in touch at hello@kalimech.com.
