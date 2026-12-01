# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

1. **SOC analysts and admins** (roles `admin`, `analyst`) who keep the dashboard open all day, watch every client,
   and respond to attacks: triage alerts, read the attack story of an attacker IP, check what the automation did,
   unblock an IP when needed, follow TheHive cases.
2. **SME owners** (role `client`) of small and medium businesses in Cambodia. They are not security people. They
   want three answers in plain language: *Am I safe? What happened? Did you handle it?* They see only their own
   company, never IP addresses, rule internals or SOAR internals.

## Product Purpose

Broyat SOC is a SOC-as-a-Service for Cambodian SMEs. The dashboard is its single window: per client it shows the
core job **detect → respond → track → notify**: what Wazuh detected, what Shuffle did automatically (block on the
client's pfSense firewall, open a TheHive alert/case, message Telegram), what is still open, and how the client
was told. Success: an analyst understands an attack and its handling in seconds; an SME owner feels informed and
safe without reading jargon.

## Positioning

An affordable, managed SOC for Cambodian SMEs built from open tools (Wazuh SIEM, Shuffle SOAR, TheHive, pfSense,
Telegram), shown in English and Khmer, where the SME owner gets a plain-language view of the same events the
analysts handle. (Inferred from the brief and the capstone title, not separately confirmed.)

## Operating Context

- Team capstone project "SOC-as-a-Service for Cambodian SMEs (SIEM + SOAR)", defended in front of a committee.
  The **Attack story** page (one attacker IP, full timeline) is the main demo screen.
- Lab: Wazuh manager + indexer (backend runs on this server), Shuffle (workflows "SSH brute force" and
  "Web attack - 2 layer response"), TheHive 5, pfSense "P2" (Client B firewall, pf table `wazuh_blocklist`),
  Telegram group "BroyatSOC". Kali attacker 172.20.10.3.
- Analysts use it on SOC screens for long sessions (dark mode is the default); SME owners check it occasionally,
  often on a phone.
- `DEMO_MODE` serves realistic mock data in raw upstream format when the lab is offline; a "DEMO DATA" badge shows it.

## Capabilities and Constraints

- Backend: FastAPI (`backend/main.py`), JWT + argon2, roles admin / analyst / client, per-user client access
  (wrong client = 404), allowlist redaction for the client role, level 7+ only for clients.
- Frontend: plain HTML/CSS/vanilla JS in `backend/static/`, served at `/app` under a strict CSP (`script-src 'self'`,
  no inline scripts or styles, no CDNs, `font-src 'self'`). No frameworks, no build step. Charts are hand-made SVG.
- Pages: Login, Overview, Alerts (+ detail drawer), Incidents, Response, Attack story, Machines, Admin;
  a simplified client view (Overview, Alerts, Machines).
- The only write action is the admin unblock on pfSense (fixed command template, validated IP, confirm dialog,
  audit log). API response shapes are final; frontend work must not change them.
- Bilingual: English + Khmer (`T.en` / `T.km`). Switching language must not change any box's size or position.
- Terminology: client = a Wazuh agent group (e.g. `client-b`); "machine" = Wazuh agent; P2 = Client B's pfSense.

## Brand Commitments

- Name and wordmark: **Broyat SOC**, simple shield logo.
- Feel the team asked for: a calm control room — quiet, dense, precise, trustworthy; calm through restraint.
  Not flashy, not a marketing site.
- Binding visual constraints from the team (details live in DESIGN.md): the "DarkMint" navy/mint palette with
  fixed semantic tokens, severity colours used only for severity, a distinct colour for automated SOAR actions;
  IBM Plex Sans / IBM Plex Mono / Kantumruy Pro, self-hosted; dark default with a light toggle; one bold element
  only — the response pipeline band on the Overview.

## Evidence on Hand

- Realistic mock data in `backend/mock/*.json` (two complete attack stories: 172.20.10.3 SSH brute force,
  203.0.113.45 web attack; one failed automation 192.0.2.77).
- No customer logos, testimonials, metrics or case studies exist; none may be invented.

## Product Principles

1. **Answer the three questions first**: am I safe, what happened, was it handled — before any detail.
2. **Show the response, not only the detection**: every attack is shown with what the automation and the team did.
3. **Same truth, two depths**: analysts and SME owners see the same events; the client view removes jargon and
   internals, never facts.
4. **Calm by default, colour only with meaning**: neutral surfaces; colour marks severity, automation or health.
5. **Bilingual as a first-class layout constraint**: English and Khmer get the same boxes.

## Accessibility & Inclusion

WCAG AA contrast (4.5:1 text), full keyboard use with a visible focus ring, icon + text for every status (never
colour alone), `prefers-reduced-motion` respected, minimum 12px text, controls at least 40px tall, Khmer rendered
with a dedicated Khmer face and a taller line-height for running text only.
