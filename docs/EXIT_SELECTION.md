# Exit selection by location (`exit_pref`)

🌐 **Language:** **English** · [Português](EXIT_SELECTION.pt-BR.md)

Sessions can request an exit location with `exit_pref` (web form, API `POST /api/sessions`, or MCP `session_create`).
Offline GeoIP databases live in `configs/geoip/` (`GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb`, gitignored).

## Modes

- `None` / `{"mode":"all"}` — any exit (default behavior).
- `{"mode":"countries","countries":["DE","FR"]}` — one or more ISO 3166-1 alpha-2 countries.
- `{"mode":"region","region":"EU"}` — continent (`AF`, `AN`, `AS`, `EU`, `NA`, `OC`, `SA` or name).
- `{"mode":"city","city":"Berlin","country":"DE"}` — city matched without accents/case; country optional.

Examples:

```python
session_create(plane="proxy", exit_pref={"mode": "countries", "countries": ["DE", "NL"]})
session_create(plane="l3", exit_pref={"mode": "city", "city": "São Paulo", "country": "BR"})
```

## Matching rules

- **Tor (proxy, no static upstream):** the broker observes the exit IP, looks it up in the offline GeoIP and checks
  `exit_pref_matches`. If it does not match, the circuit is rotated and verified again up to `EXIT_PREF_MAX_ATTEMPTS`
  (default 10). If no matching exit is found, traffic is blocked (fail-closed). Country/continent work well for countries
  with many exits; city is best-effort. GeoIP must be configured (`GEOIP_CITY_DB`/`GEOIP_ASN_DB`); otherwise `exit_pref`
  on Tor is rejected with HTTP 400.
- **L3 gateways:** matching uses gateway metadata from `configs/vpn/active/gw-N.geo.yaml` (generated when applying a VPN
  profile in the dashboard if country/city are provided, or created manually). `country`, `city`, `region`, `label`.
  Compatible gateways form the session pool; `rotate` cycles only within it. Without a compatible gateway, the API returns
  HTTP 400 listing available gateways.
- **Static proxies:** metadata comes from the proxy registration (`country`, `city`, `region`, `label`); matching uses the
  same `exit_pref_matches`. Rotation cycles only between compatible proxies. An explicit proxy that does not match the
  requested location is rejected (HTTP 400).
- **Validation:** creation rejects unknown `exit_pref` modes, invalid country/region codes or city without a non-empty
  name; the UI builds the payload from the **Exit location** selector and chips.

## Audit and report

`session_create` and `session_rotate` audit `exit_pref` (summary) and the chosen exit; reports list sessions with
`exit_pref`/`exit_label`. Directory selection is best-effort for city and depends on provider/GeoIP quality.
