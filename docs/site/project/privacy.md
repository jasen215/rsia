---
title: Privacy
description: What the rsia documentation site collects, how Google Tag Manager is used, how theme preference and search work locally, and how GitHub Pages handles hosting logs.
---

# Privacy

This site is a static documentation site. It is built ahead of time and served as plain files. There is no application server, no account system, and no form.

## Analytics

The site uses Google Analytics 4 (measurement ID `G-YWVWR57BH5`) to measure how the documentation is used. The measurement script is loaded from `googletagmanager.com`. Google Analytics may receive the page you visited, the referring page, an approximate location derived from your IP address, and interaction events, and may set or read cookies in your browser.

The project controls the analytics configuration; Google controls how it processes the resulting data. See the [Google Privacy Policy](https://policies.google.com/privacy). To avoid this measurement, block `googletagmanager.com` or disable JavaScript for this site; pages are still delivered as static HTML.

## What the site does not use

- No advertising.
- No third-party fonts or embeds other than the analytics script described above.
- No account system, form, or newsletter signup.

Apart from the Google Analytics request described above, rendering a page makes no third-party request.

## Local storage

VitePress remembers whether you chose the light or dark theme. That preference is stored in your browser's `localStorage` under a site-local key. It is not transmitted anywhere, it is not a cookie, and clearing site data removes it. No other site setting is persisted.

## Search

Site search uses a local index that ships with the site. When you type a query, the matching runs in your browser against that downloaded index. The query text is not sent to a server, and no search provider receives it.

## Hosting and access logs

The site is hosted on GitHub Pages. GitHub, as the hosting provider, records access logs for requests to the site, and those records are outside this project's control. This page does not claim that no logs exist. For how GitHub handles this data, see the [GitHub General Privacy Statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement).

## Links to other sites

Pages link to GitHub for releases, security reports, and source. Following such a link takes you to a site governed by its own privacy policy. This site does not embed content from those destinations.

## Changes

If the site ever adds a feature that changes any statement above, this page is updated in the same change. The current statement describes the site as built from the `main` branch.

## Related pages

- [Security policy](/project/security)
- [Security model](/guide/security-model)
