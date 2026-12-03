# Licence requirements: plugin-platform-googlecloud

What the licences of this repository, and of what it uses, ask of anyone who copies, ships or runs it.

## This repository's code

Everything in this repository that is not listed under the next heading is Liminal's own code, released under the
BSD Zero Clause License (0BSD, SPDX `0BSD`). The full text is in [LICENSE](LICENSE). In short: use it for anything,
copy it, change it, ship it or sell it, with or without credit. There are no conditions, and there is no warranty.

The copyright holder (the Liminal authors, pcxmac-dev) may release future versions under a stricter licence if that
is ever needed. Every version already released stays 0BSD: what you have under 0BSD, you keep under 0BSD.

Outside contributions are accepted only under 0BSD, on terms that keep that freedom: by sending one, you release it
under 0BSD and agree that the copyright holder may release later versions, your contribution included, under a
stricter licence.

## Third-party parts in this repository

None.

## Dependencies (installed, not included)

- **liminal-libs** (`liminal-libs>=1.49.9`): Liminal's own library (pcxmac-dev/liminal-libs). It is 0BSD under the same decision (D21) as this repository. Its own bundled parts and dependencies are listed in its LICENSE.md.
- **cryptography** (`>=42`, the Python Cryptographic Authority), for the RS256 signature of a service account's token: Apache-2.0 OR BSD-3-Clause. Its wheels carry OpenSSL (Apache-2.0). It brings **cffi** (MIT-0: no conditions at all) and **pycparser** (BSD-3-Clause).
- **pytest** (the `dev` extra, for the tests only; not needed to run the plugin): MIT.

These are installed by pip beside this package. None of them is included in this repository. They are notice-only: if you redistribute one, keep its licence notice with it. Apache-2.0 parts that ship a NOTICE file need it kept as well.

## Software and services it drives

- **Compute Engine**, **Cloud DNS**, the **Cloud Billing Catalog** and Google's **OAuth 2.0** token endpoint, over plain REST with your service account (kept by the login). No Google SDK is used. Use is under the Google Cloud terms (https://cloud.google.com/terms, linked on the plugin's page) for your project.

Hosted services, not software: there is no code licence. Using them binds your project to Google's terms, and what they make costs money (the plugin makes only the changes that cost nothing, each confirmed).

## Data terms

- What the plugin reads is your own project's data (instances, disks, addresses, firewall rules, zones, SSH keys) and the public price catalog, shown to you only, under the Google Cloud terms. Terms for re-publishing the catalog: UNKNOWN (to confirm); the plugin does not.

Liminal's master licence summary: https://github.com/pcxmac-dev/liminal/blob/main/LICENSES.md
