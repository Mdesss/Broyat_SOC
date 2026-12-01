"use strict";
/* Broyat SOC — core: i18n, theme, API, widget states, drawer, modal, toast, router, refresh.
   Plain vanilla JS under a strict CSP: no inline scripts, no frameworks, no CDNs.
   Globals kept from Yeam Ops (T, lang, token, $, el, api, applyLang, fixTime, levelClass)
   are used by admin.js / pending.js / wizard.js. */

const T = {
  en: {
    story_summary: "Summary", story_timeline: "Timeline",
    min_level: "Minimum level", search_lbl: "Search", group_repeats: "Group repeats",
    threats_hint: "Attacks and suspicious activity", posture_hint: "Security settings checked by Wazuh (CIS benchmarks)",
    prev_alert: "Previous alert", next_alert: "Next alert", d_log_utc: "Raw log (server time, UTC)", repeats: "Repeats",
    ttb: "Time to block", dur_s: "{s} s", dur_m: "{m} min {s} s", dur_h: "{h} h {m} min",
    tl_detect: "Wazuh detected {n} alerts on {agent}", tl_auto: "Shuffle ran “{wf}”", tl_notify: "Client notified on Telegram",
    st_notify_via_short: "via SOAR workflow", th_alert_lbl: "alert", th_case_lbl: "case", th_sev: "severity {s}",
    pipe_title: "Response pipeline, last 24 hours",
    st_detected_l: "Detected", st_escalated_l: "Escalated", st_blocked_l: "Auto-blocked", st_case_l: "Case opened", st_notified_l: "Client notified",
    st_detected_c: "Wazuh alerts", st_detected_cc: "security warnings", st_escalated_c: "high or critical · {n} critical",
    st_blocked_c: "IPs blocked on {fw}", st_case_c: "TheHive items · {n} open", st_notified_c: "Telegram, via SOAR", st_notified_cc: "Telegram alerts, via SOAR", st_on: "On",
    safe_quiet: "All quiet: no serious attacks in the last 24 hours.",
    safe_handled: "Attacks were handled: {b} attacker IP(s) blocked automatically, {o} case(s) still open.",
    safe_watch: "{e} serious alert(s) and nothing blocked yet. The SOC team is looking at them.",
    top_mitre_c: "Types of attack", mitre_sub_c: "What attackers tried, in plain words",
    sev_plain_critical: "Act now", sev_plain_high: "Review soon", sev_plain_medium: "Worth a look", sev_plain_low: "For information",
    rel_now: "just now", rel_min: "{n} min ago", rel_hour: "{n} h ago", rel_day: "{n} d ago",
    tagline: "We watch over your business, day and night.",
    sub: "Security monitoring and automatic response for Cambodian SMEs.",
    lp1: "24/7 monitoring of your servers and computers",
    lp2: "Attackers are blocked automatically, in seconds",
    lp3: "Your data stays private: you only see your own company",
    signin: "Sign in", signin_sub: "Use the account your SOC team gave you.",
    show_pw: "Show or hide the password", forgot: "Forgot your password or locked out? Ask your Broyat SOC contact to reset it.",
    locked_for: "Too many attempts. Try again in {n} min.",
    user: "Username", pass: "Password", go: "Sign in", logout: "Sign out",
    bad: "Incorrect username or password", locked: "Too many attempts. Try again later.",
    neterr: "Can't reach the Broyat SOC server. Check your connection.",
    client: "Client", noclient: "No clients available", updated: "Updated", paused: "paused",
    refresh: "Refresh now", theme: "Switch light / dark", menu: "Open menu", collapse: "Collapse menu",
    close: "Close", demo: "DEMO DATA", demo_hint: "Demo mode: realistic sample data, not the live lab.",
    nav_overview: "Overview", nav_alerts: "Alerts", nav_incidents: "Incidents", nav_response: "Response",
    nav_story: "Attack story", nav_machines: "Machines", nav_admin: "Admin",
    overview: "Security overview", last24: "Last 24 hours", perhour: "Alerts per hour", sevmix: "Severity mix",
    top_attackers: "Top attackers", click_story: "Click an IP to see its attack story",
    top_mitre: "Top attack techniques", mitre_sub: "MITRE ATT&CK, in plain words",
    latest_high: "Latest high-severity alerts", soar_recent: "Latest automatic responses", see_all: "See all",
    what_happened: "What happened today",
    k_alerts: "Alerts (24h)", k_cases: "Open cases", k_blocked: "IPs blocked now", k_machines: "Machines online",
    k_threats_c: "Security warnings (24h)", k_blocked_c: "Attackers blocked", k_cases_c: "Open incidents",
    k_cases_ctx: "{n} new TheHive alerts in 24h", k_blocked_ctx: "on firewall {fw}", k_blocked_none: "No firewall connected",
    k_machines_ctx: "{n} offline", k_machines_ok: "All machines online", k_alerts_ctx: "of which {n} critical",
    k_blocked_ctx_c: "Stopped automatically by our firewall", k_cases_ctx_c: "Our team is working on them",
    critical: "Critical", high: "High", medium: "Medium", low: "Low",
    sev_hint_critical: "Level 12+", sev_hint_high: "Level 9–11", sev_hint_medium: "Level 7–8", sev_hint_low: "Below 7",
    total: "Total", peak: "Peak", at: "at", per_hour_avg: "Average per hour",
    alerts: "alerts", alert: "alert",
    ip: "IP address", count: "Alerts", max_level: "Highest level", blocked: "Blocked", not_blocked: "Not blocked",
    last_seen: "Last seen", technique: "Technique", meaning: "What it means", yes: "Yes", no: "No",
    threats: "Threats", posture: "Security posture", category: "Category", level: "Level", lvl_all: "All levels",
    search: "Search description, machine, IP…", time: "Time", machine: "Machine", desc: "Description",
    srcip: "Source IP", mitre: "MITRE", severity: "Severity", rule: "Rule",
    none_alerts: "No alerts match these filters", none_alerts_ok: "No alerts in the last 24 hours",
    none_high: "No high-severity alerts in the last 24 hours", none_attackers: "No attackers seen in the last 24 hours",
    none_mitre: "No attack techniques seen in the last 24 hours", none_plain: "Nothing worrying happened today",
    none_soar: "No automatic responses yet", none_blocked: "No IP is blocked right now",
    none_machines: "No approved machines yet", none_incidents: "No incidents for this client",
    th_alerts: "TheHive alerts", th_cases: "TheHive cases", incidents_sub: "Alerts and cases in TheHive for this client",
    title: "Title", status: "Status", tags: "Tags", age: "Age", open_th: "Open in TheHive", prev: "Previous", next: "Next",
    page_n: "Page {n}", observables: "Observables", assignee: "Assignee", number: "Number",
    response_sub: "What our automation did, and what is blocked on the firewall",
    soar_runs: "Automatic responses (Shuffle SOAR)", soar_sub: "SSH brute force · Web attack",
    blocked_now: "Blocked on firewall", workflow: "Workflow", result: "Result", started: "Started", duration: "Duration",
    steps: "Steps", success: "Success", failed: "Failed", running: "Running", unknown: "Unknown",
    unblock: "Unblock", unblock_q: "Unblock {ip}?",
    unblock_text: "This removes {ip} from the {fw} blocklist ({table}). The attacker will be able to reach the client's network again. This action is written to the audit log.",
    cancel: "Cancel", unblocked: "{ip} was removed from the blocklist", story: "Attack story",
    lookupip: "Check an IP address", lookup_sub: "Reputation lookup through Shuffle (AbuseIPDB)", check: "Check",
    checking: "Checking…", risk_low: "Low risk", risk_sus: "Suspicious", risk_bad: "Known bad", reports: "reports",
    lookup_fail: "Lookup failed", lookup_invalid: "Enter a public IP address", lookup_slow: "Still waiting for a result",
    f_isp: "ISP", f_usage: "Usage type", f_domain: "Domain", f_country: "Country", f_reporters: "Distinct reporters",
    f_last: "Last reported", f_tor: "Tor exit node",
    story_sub: "Everything that happened with one attacker IP, in order",
    attacker_ip: "Attacker IP", show_story: "Show story", try_ip: "Try:",
    story_empty: "Enter an IP address, or click one in Top attackers.",
    story_none: "Nothing found for this IP in the last {h} hours",
    st_detect: "Wazuh detection", st_auto: "Shuffle automation ran", st_block: "Blocked on firewall",
    st_alert: "TheHive alert created", st_case: "TheHive case created", st_notify: "Telegram notified",
    st_notify_via: "Telegram message sent via SOAR workflow",
    st_notify_inferred: "Inferred from the successful SOAR run",
    st_notify_confirmed: "The workflow's Telegram step succeeded",
    st_block_title: "{ip} blocked on firewall {fw}", st_block_meta: "firewall table {table} · time taken from the Shuffle run",
    st_status_blocked: "Blocked on {fw}", st_status_open: "Not blocked",
    st_detections: "Detections", st_first: "First seen", st_last: "Last seen", st_level: "Highest level", st_machines: "Machines",
    times: "×{n}", partial: "Part of the story is missing:", not_blocked_warn: "This IP is not on the firewall blocklist.",
    nav_story_from: "Open attack story",
    m_status: "Status", os: "System", m_alerts: "Alerts (24h)", m_posture: "Security score", m_seen: "Last seen",
    m_added: "Added", m_ip: "IP address", m_agent: "Agent version", m_pass: "Passed", m_fail: "Failed",
    m_scan: "Last scan", m_policy: "Policy", m_sev: "Alerts in the last 24 hours", m_count: "{up} of {n} online",
    st_active: "Online", st_disconnected: "Offline", st_never_connected: "Never connected", st_pending: "Pending",
    d_happened: "What happened", d_did: "What we did", d_details: "Details", d_log: "Raw log",
    d_blocked_yes: "Blocked on firewall {fw}", d_blocked_no: "Not blocked on the firewall",
    d_auto_yes: "Automatic response ran ({wf})", d_auto_fail: "Automatic response failed ({wf})", d_auto_no: "No automatic response for this IP",
    d_th_none: "No TheHive alert or case mentions this IP", d_loading: "Checking what we did…",
    d_no_ip: "This alert has no source IP, so there is nothing to block.",
    hint_low: "Informational. No action needed unless it keeps repeating.",
    hint_med: "Worth a look when you have time. Check whether the activity was expected.",
    hint_high: "Review soon. Confirm with the machine's owner whether this was expected.",
    hint_crit: "Act now: treat this as a possible incident and escalate.",
    admin_sub: "Users, machines waiting for approval, audit log", add_client: "Add client",
    health: "Connections", health_sub: "Can the dashboard reach each system?", users: "Users", audit: "Audit log",
    pending: "Machines waiting for approval", new_user: "New user",
    h_ok: "Connected", h_demo: "Demo data", h_fail: "Problem",
    err_reach: "Can't reach {sys} — retrying", err_generic: "Something went wrong ({code}) — retrying",
    err_retry: "We try again automatically every 30 seconds.",
    err_fix_staff: "Check this system in Admin → Connections. The rest of the page keeps working.",
    err_fix_client: "Your SOC team sees this too. The rest of the page keeps working.",
    plain_password_guessing: "Someone kept trying to guess the password on {agent}.",
    plain_web_attack: "Someone attacked the website on {agent} (trying to break into the database).",
    plain_web_scan: "Someone scanned the website on {agent} to find hidden pages.",
    plain_login_failed: "Several sign-ins failed on {agent}.",
    plain_file_changed: "An important file changed on {agent}.",
    plain_account_changed: "A user account was changed on {agent}.",
    plain_posture: "A security setting needs fixing on {agent}.",
    plain_other: "{desc}",
    plain_count: "{n} warnings", plain_count_1: "1 warning", plain_blocked: "We blocked {n} attacker(s) automatically. You don't need to do anything.",
  },
  km: {
    story_summary: "សេចក្តីសង្ខេប", story_timeline: "លំដាប់ពេលវេលា",
    min_level: "កម្រិតអប្បបរមា", search_lbl: "ស្វែងរក", group_repeats: "ដាក់ជាក្រុម",
    threats_hint: "ការវាយប្រហារ និងសកម្មភាពគួរឱ្យសង្ស័យ", posture_hint: "ការកំណត់សុវត្ថិភាពដែល Wazuh ពិនិត្យ (CIS)",
    prev_alert: "ការជូនដំណឹងមុន", next_alert: "ការជូនដំណឹងបន្ទាប់", d_log_utc: "កំណត់ហេតុដើម (ម៉ោងម៉ាស៊ីនមេ UTC)", repeats: "ចំនួនដង",
    ttb: "ពេលវេលារហូតដល់រារាំង", dur_s: "{s} វិនាទី", dur_m: "{m} នាទី {s} វិនាទី", dur_h: "{h} ម៉ោង {m} នាទី",
    tl_detect: "Wazuh បានរកឃើញការជូនដំណឹង {n} នៅលើ {agent}", tl_auto: "Shuffle បានដំណើរការ “{wf}”", tl_notify: "បានជូនដំណឹងអតិថិជនតាម Telegram",
    st_notify_via_short: "តាមលំហូរការងារ SOAR", th_alert_lbl: "ការជូនដំណឹង", th_case_lbl: "ករណី", th_sev: "កម្រិត {s}",
    pipe_title: "លំហូរការឆ្លើយតប ២៤ ម៉ោងចុងក្រោយ",
    st_detected_l: "បានរកឃើញ", st_escalated_l: "បានលើកកម្រិត", st_blocked_l: "រារាំងស្វ័យប្រវត្តិ", st_case_l: "បានបើកករណី", st_notified_l: "បានជូនដំណឹងអតិថិជន",
    st_detected_c: "ការជូនដំណឹង Wazuh", st_detected_cc: "ការព្រមានសុវត្ថិភាព", st_escalated_c: "ខ្ពស់ ឬធ្ងន់ធ្ងរ · {n} ធ្ងន់ធ្ងរខ្លាំង",
    st_blocked_c: "IP ដែលបានរារាំងនៅលើ {fw}", st_case_c: "ធាតុ TheHive · {n} កំពុងបើក", st_notified_c: "Telegram តាម SOAR", st_notified_cc: "ការជូនដំណឹង Telegram តាម SOAR", st_on: "បើក",
    safe_quiet: "ស្ងប់ស្ងាត់៖ គ្មានការវាយប្រហារធ្ងន់ធ្ងរក្នុង ២៤ ម៉ោងចុងក្រោយ។",
    safe_handled: "ការវាយប្រហារត្រូវបានដោះស្រាយ៖ IP អ្នកវាយប្រហារ {b} ត្រូវបានរារាំងដោយស្វ័យប្រវត្តិ ករណី {o} នៅបើក។",
    safe_watch: "ការជូនដំណឹងធ្ងន់ធ្ងរ {e} ហើយមិនទាន់រារាំងអ្វីទេ។ ក្រុម SOC កំពុងពិនិត្យ។",
    top_mitre_c: "ប្រភេទការវាយប្រហារ", mitre_sub_c: "អ្វីដែលអ្នកវាយប្រហារបានសាកល្បង ជាពាក្យសាមញ្ញ",
    sev_plain_critical: "ធ្វើសកម្មភាពឥឡូវនេះ", sev_plain_high: "ពិនិត្យឆាប់ៗ", sev_plain_medium: "គួរមើល", sev_plain_low: "សម្រាប់ជាព័ត៌មាន",
    rel_now: "ឥឡូវនេះ", rel_min: "{n} នាទីមុន", rel_hour: "{n} ម៉ោងមុន", rel_day: "{n} ថ្ងៃមុន",
    tagline: "យើងយាមការពារអាជីវកម្មរបស់អ្នក ទាំងយប់ទាំងថ្ងៃ។",
    sub: "ការតាមដានសុវត្ថិភាព និងការឆ្លើយតបដោយស្វ័យប្រវត្តិ សម្រាប់សហគ្រាសធុនតូច និងមធ្យមនៅកម្ពុជា។",
    lp1: "តាមដានម៉ាស៊ីនមេ និងកុំព្យូទ័ររបស់អ្នក ២៤ ម៉ោង ៧ ថ្ងៃ",
    lp2: "អ្នកវាយប្រហារត្រូវបានរារាំងដោយស្វ័យប្រវត្តិ ក្នុងរយៈពេលប៉ុន្មានវិនាទី",
    lp3: "ទិន្នន័យរបស់អ្នកមានឯកជនភាព៖ អ្នកឃើញតែក្រុមហ៊ុនរបស់អ្នកប៉ុណ្ណោះ",
    signin: "ចូលប្រើប្រាស់", signin_sub: "ប្រើគណនីដែលក្រុម SOC បានផ្តល់ឱ្យអ្នក។",
    show_pw: "បង្ហាញ ឬលាក់ពាក្យសម្ងាត់", forgot: "ភ្លេចពាក្យសម្ងាត់ ឬត្រូវបានចាក់សោ? សូមសួរអ្នកទំនាក់ទំនង Broyat SOC របស់អ្នកដើម្បីកំណត់ឡើងវិញ។",
    locked_for: "ព្យាយាមច្រើនពេក។ សូមព្យាយាមម្តងទៀតក្នុងរយៈពេល {n} នាទី។",
    user: "ឈ្មោះអ្នកប្រើប្រាស់", pass: "ពាក្យសម្ងាត់", go: "ចូល", logout: "ចាកចេញ",
    bad: "ឈ្មោះអ្នកប្រើប្រាស់ ឬពាក្យសម្ងាត់មិនត្រឹមត្រូវ", locked: "ព្យាយាមច្រើនពេក សូមព្យាយាមម្តងទៀតពេលក្រោយ",
    neterr: "មិនអាចភ្ជាប់ទៅម៉ាស៊ីនមេ Broyat SOC បានទេ។ សូមពិនិត្យការតភ្ជាប់របស់អ្នក។",
    client: "អតិថិជន", noclient: "មិនមានអតិថិជនទេ", updated: "ធ្វើបច្ចុប្បន្នភាព", paused: "បានផ្អាក",
    refresh: "ផ្ទុកឡើងវិញឥឡូវនេះ", theme: "ប្តូរពន្លឺ / ងងឹត", menu: "បើកម៉ឺនុយ", collapse: "បង្រួមម៉ឺនុយ",
    close: "បិទ", demo: "ទិន្នន័យសាកល្បង", demo_hint: "របៀបសាកល្បង៖ ទិន្នន័យគំរូ មិនមែនមន្ទីរពិសោធន៍ពិតទេ។",
    nav_overview: "ទិដ្ឋភាពទូទៅ", nav_alerts: "ការជូនដំណឹង", nav_incidents: "ឧប្បត្តិហេតុ", nav_response: "ការឆ្លើយតប",
    nav_story: "រឿងរ៉ាវការវាយប្រហារ", nav_machines: "ម៉ាស៊ីន", nav_admin: "គ្រប់គ្រង",
    overview: "ទិដ្ឋភាពសុវត្ថិភាព", last24: "២៤ ម៉ោងចុងក្រោយ", perhour: "ការជូនដំណឹងក្នុងមួយម៉ោង", sevmix: "កម្រិតធ្ងន់ធ្ងរ",
    top_attackers: "អ្នកវាយប្រហារច្រើនជាងគេ", click_story: "ចុចលើ IP ដើម្បីមើលរឿងរ៉ាវការវាយប្រហារ",
    top_mitre: "បច្ចេកទេសវាយប្រហារសំខាន់ៗ", mitre_sub: "MITRE ATT&CK ជាពាក្យសាមញ្ញ",
    latest_high: "ការជូនដំណឹងធ្ងន់ធ្ងរថ្មីៗ", soar_recent: "ការឆ្លើយតបស្វ័យប្រវត្តិថ្មីៗ", see_all: "មើលទាំងអស់",
    what_happened: "អ្វីដែលបានកើតឡើងថ្ងៃនេះ",
    k_alerts: "ការជូនដំណឹង (២៤ ម៉ោង)", k_cases: "ករណីកំពុងបើក", k_blocked: "IP ដែលកំពុងរារាំង", k_machines: "ម៉ាស៊ីនកំពុងតភ្ជាប់",
    k_threats_c: "ការព្រមានសុវត្ថិភាព (២៤ ម៉ោង)", k_blocked_c: "អ្នកវាយប្រហារដែលបានរារាំង", k_cases_c: "ឧប្បត្តិហេតុកំពុងដោះស្រាយ",
    k_cases_ctx: "ការជូនដំណឹង TheHive ថ្មី {n} ក្នុង ២៤ ម៉ោង", k_blocked_ctx: "នៅលើជញ្ជាំងភ្លើង {fw}", k_blocked_none: "មិនទាន់ភ្ជាប់ជញ្ជាំងភ្លើង",
    k_machines_ctx: "{n} ដាច់ការតភ្ជាប់", k_machines_ok: "ម៉ាស៊ីនទាំងអស់កំពុងតភ្ជាប់", k_alerts_ctx: "ក្នុងនោះ {n} ធ្ងន់ធ្ងរខ្លាំង",
    k_blocked_ctx_c: "បានបញ្ឈប់ដោយស្វ័យប្រវត្តិដោយជញ្ជាំងភ្លើងរបស់យើង", k_cases_ctx_c: "ក្រុមរបស់យើងកំពុងដោះស្រាយ",
    critical: "ធ្ងន់ធ្ងរខ្លាំង", high: "ខ្ពស់", medium: "មធ្យម", low: "ទាប",
    sev_hint_critical: "កម្រិត 12+", sev_hint_high: "កម្រិត 9–11", sev_hint_medium: "កម្រិត 7–8", sev_hint_low: "ក្រោម 7",
    total: "សរុប", peak: "ខ្ពស់បំផុត", at: "នៅម៉ោង", per_hour_avg: "មធ្យមក្នុងមួយម៉ោង",
    alerts: "ការជូនដំណឹង", alert: "ការជូនដំណឹង",
    ip: "អាសយដ្ឋាន IP", count: "ការជូនដំណឹង", max_level: "កម្រិតខ្ពស់បំផុត", blocked: "បានរារាំង", not_blocked: "មិនទាន់រារាំង",
    last_seen: "ឃើញចុងក្រោយ", technique: "បច្ចេកទេស", meaning: "អត្ថន័យ", yes: "បាទ/ចាស", no: "ទេ",
    threats: "ការគំរាមកំហែង", posture: "ស្ថានភាពសុវត្ថិភាព", category: "ប្រភេទ", level: "កម្រិត", lvl_all: "គ្រប់កម្រិត",
    search: "ស្វែងរក ការពិពណ៌នា ម៉ាស៊ីន IP…", time: "ពេលវេលា", machine: "ម៉ាស៊ីន", desc: "ការពិពណ៌នា",
    srcip: "IP ប្រភព", mitre: "MITRE", severity: "កម្រិតធ្ងន់ធ្ងរ", rule: "ច្បាប់",
    none_alerts: "គ្មានការជូនដំណឹងត្រូវនឹងតម្រងនេះទេ", none_alerts_ok: "គ្មានការជូនដំណឹងក្នុង ២៤ ម៉ោងចុងក្រោយ",
    none_high: "គ្មានការជូនដំណឹងធ្ងន់ធ្ងរក្នុង ២៤ ម៉ោងចុងក្រោយ", none_attackers: "មិនឃើញអ្នកវាយប្រហារក្នុង ២៤ ម៉ោងចុងក្រោយ",
    none_mitre: "មិនឃើញបច្ចេកទេសវាយប្រហារក្នុង ២៤ ម៉ោងចុងក្រោយ", none_plain: "ថ្ងៃនេះគ្មានអ្វីគួរឱ្យព្រួយបារម្ភទេ",
    none_soar: "មិនទាន់មានការឆ្លើយតបស្វ័យប្រវត្តិ", none_blocked: "បច្ចុប្បន្នមិនមាន IP ត្រូវបានរារាំងទេ",
    none_machines: "មិនទាន់មានម៉ាស៊ីនដែលបានអនុម័ត", none_incidents: "គ្មានឧប្បត្តិហេតុសម្រាប់អតិថិជននេះ",
    th_alerts: "ការជូនដំណឹង TheHive", th_cases: "ករណី TheHive", incidents_sub: "ការជូនដំណឹង និងករណីក្នុង TheHive សម្រាប់អតិថិជននេះ",
    title: "ចំណងជើង", status: "ស្ថានភាព", tags: "ស្លាក", age: "អាយុ", open_th: "បើកក្នុង TheHive", prev: "មុន", next: "បន្ទាប់",
    page_n: "ទំព័រ {n}", observables: "ភស្តុតាង", assignee: "អ្នកទទួលខុសត្រូវ", number: "លេខ",
    response_sub: "អ្វីដែលស្វ័យប្រវត្តិកម្មរបស់យើងបានធ្វើ និងអ្វីដែលត្រូវបានរារាំងនៅលើជញ្ជាំងភ្លើង",
    soar_runs: "ការឆ្លើយតបស្វ័យប្រវត្តិ (Shuffle SOAR)", soar_sub: "SSH brute force · Web attack",
    blocked_now: "បានរារាំងនៅលើជញ្ជាំងភ្លើង", workflow: "លំហូរការងារ", result: "លទ្ធផល", started: "ចាប់ផ្តើម", duration: "រយៈពេល",
    steps: "ជំហាន", success: "ជោគជ័យ", failed: "បរាជ័យ", running: "កំពុងដំណើរការ", unknown: "មិនស្គាល់",
    unblock: "ឈប់រារាំង", unblock_q: "ឈប់រារាំង {ip} ?",
    unblock_text: "សកម្មភាពនេះនឹងដក {ip} ចេញពីបញ្ជីរារាំងរបស់ {fw} ({table})។ អ្នកវាយប្រហារនឹងអាចចូលបណ្តាញរបស់អតិថិជនម្តងទៀត។ សកម្មភាពនេះត្រូវបានកត់ត្រាក្នុងកំណត់ហេតុសវនកម្ម។",
    cancel: "បោះបង់", unblocked: "{ip} ត្រូវបានដកចេញពីបញ្ជីរារាំង", story: "រឿងរ៉ាវការវាយប្រហារ",
    lookupip: "ពិនិត្យអាសយដ្ឋាន IP", lookup_sub: "ពិនិត្យកេរ្តិ៍ឈ្មោះតាមរយៈ Shuffle (AbuseIPDB)", check: "ពិនិត្យ",
    checking: "កំពុងពិនិត្យ…", risk_low: "ហានិភ័យទាប", risk_sus: "គួរឱ្យសង្ស័យ", risk_bad: "គ្រោះថ្នាក់ដែលស្គាល់", reports: "របាយការណ៍",
    lookup_fail: "ការពិនិត្យបរាជ័យ", lookup_invalid: "សូមបញ្ចូលអាសយដ្ឋាន IP សាធារណៈ", lookup_slow: "នៅតែកំពុងរង់ចាំលទ្ធផល",
    f_isp: "អ្នកផ្តល់សេវាអ៊ីនធឺណិត", f_usage: "ប្រភេទការប្រើប្រាស់", f_domain: "ដែន", f_country: "ប្រទេស", f_reporters: "អ្នករាយការណ៍ផ្សេងគ្នា",
    f_last: "រាយការណ៍ចុងក្រោយ", f_tor: "ថ្នាំង Tor",
    story_sub: "អ្វីៗទាំងអស់ដែលបានកើតឡើងជាមួយ IP អ្នកវាយប្រហារមួយ តាមលំដាប់",
    attacker_ip: "IP អ្នកវាយប្រហារ", show_story: "បង្ហាញរឿងរ៉ាវ", try_ip: "សាកល្បង៖",
    story_empty: "បញ្ចូលអាសយដ្ឋាន IP ឬចុចលើ IP មួយក្នុងបញ្ជីអ្នកវាយប្រហារ។",
    story_none: "រកមិនឃើញអ្វីសម្រាប់ IP នេះក្នុង {h} ម៉ោងចុងក្រោយ",
    st_detect: "Wazuh បានរកឃើញ", st_auto: "ស្វ័យប្រវត្តិកម្ម Shuffle បានដំណើរការ", st_block: "បានរារាំងនៅលើជញ្ជាំងភ្លើង",
    st_alert: "បានបង្កើតការជូនដំណឹង TheHive", st_case: "បានបង្កើតករណី TheHive", st_notify: "បានជូនដំណឹងតាម Telegram",
    st_notify_via: "សារ Telegram ត្រូវបានផ្ញើតាមលំហូរការងារ SOAR",
    st_notify_inferred: "សន្និដ្ឋានពីការដំណើរការ SOAR ដែលជោគជ័យ",
    st_notify_confirmed: "ជំហាន Telegram របស់លំហូរការងារបានជោគជ័យ",
    st_block_title: "{ip} ត្រូវបានរារាំងនៅលើជញ្ជាំងភ្លើង {fw}", st_block_meta: "តារាងជញ្ជាំងភ្លើង {table} · ពេលវេលាយកពីការដំណើរការ Shuffle",
    st_status_blocked: "បានរារាំងនៅលើ {fw}", st_status_open: "មិនទាន់រារាំង",
    st_detections: "ការរកឃើញ", st_first: "ឃើញដំបូង", st_last: "ឃើញចុងក្រោយ", st_level: "កម្រិតខ្ពស់បំផុត", st_machines: "ម៉ាស៊ីន",
    times: "×{n}", partial: "ផ្នែកខ្លះនៃរឿងរ៉ាវបាត់៖", not_blocked_warn: "IP នេះមិនស្ថិតក្នុងបញ្ជីរារាំងរបស់ជញ្ជាំងភ្លើងទេ។",
    nav_story_from: "បើករឿងរ៉ាវការវាយប្រហារ",
    m_status: "ស្ថានភាព", os: "ប្រព័ន្ធ", m_alerts: "ការជូនដំណឹង (២៤ ម៉ោង)", m_posture: "ពិន្ទុសុវត្ថិភាព", m_seen: "ឃើញចុងក្រោយ",
    m_added: "បានបន្ថែម", m_ip: "អាសយដ្ឋាន IP", m_agent: "កំណែភ្នាក់ងារ", m_pass: "ជាប់", m_fail: "ធ្លាក់",
    m_scan: "ការស្កេនចុងក្រោយ", m_policy: "គោលការណ៍", m_sev: "ការជូនដំណឹងក្នុង ២៤ ម៉ោងចុងក្រោយ", m_count: "{up} ក្នុងចំណោម {n} កំពុងតភ្ជាប់",
    st_active: "តភ្ជាប់", st_disconnected: "ដាច់ការតភ្ជាប់", st_never_connected: "មិនទាន់តភ្ជាប់", st_pending: "កំពុងរង់ចាំ",
    d_happened: "អ្វីដែលបានកើតឡើង", d_did: "អ្វីដែលយើងបានធ្វើ", d_details: "ព័ត៌មានលម្អិត", d_log: "កំណត់ហេតុដើម",
    d_blocked_yes: "បានរារាំងនៅលើជញ្ជាំងភ្លើង {fw}", d_blocked_no: "មិនទាន់រារាំងនៅលើជញ្ជាំងភ្លើង",
    d_auto_yes: "ការឆ្លើយតបស្វ័យប្រវត្តិបានដំណើរការ ({wf})", d_auto_fail: "ការឆ្លើយតបស្វ័យប្រវត្តិបរាជ័យ ({wf})", d_auto_no: "គ្មានការឆ្លើយតបស្វ័យប្រវត្តិសម្រាប់ IP នេះ",
    d_th_none: "គ្មានការជូនដំណឹង ឬករណី TheHive និយាយពី IP នេះ", d_loading: "កំពុងពិនិត្យអ្វីដែលយើងបានធ្វើ…",
    d_no_ip: "ការជូនដំណឹងនេះគ្មាន IP ប្រភព ដូច្នេះគ្មានអ្វីត្រូវរារាំងទេ។",
    hint_low: "សម្រាប់ជាព័ត៌មាន។ មិនចាំបាច់ធ្វើអ្វីទេ លុះត្រាតែវាកើតឡើងម្តងហើយម្តងទៀត។",
    hint_med: "គួរពិនិត្យនៅពេលទំនេរ។ ពិនិត្យថាតើសកម្មភាពនេះត្រូវបានរំពឹងទុកឬទេ។",
    hint_high: "ពិនិត្យឆាប់ៗ។ សួរម្ចាស់ម៉ាស៊ីនថាតើនេះត្រូវបានរំពឹងទុកឬទេ។",
    hint_crit: "ធ្វើសកម្មភាពឥឡូវនេះ៖ ចាត់ទុកថាជាឧប្បត្តិហេតុដែលអាចកើតមាន ហើយរាយការណ៍បន្ត។",
    admin_sub: "អ្នកប្រើប្រាស់ ម៉ាស៊ីនរង់ចាំការអនុម័ត កំណត់ហេតុសវនកម្ម", add_client: "បន្ថែមអតិថិជន",
    health: "ការតភ្ជាប់", health_sub: "តើផ្ទាំងគ្រប់គ្រងអាចភ្ជាប់ទៅប្រព័ន្ធនីមួយៗបានទេ?", users: "អ្នកប្រើប្រាស់", audit: "កំណត់ហេតុសវនកម្ម",
    pending: "ម៉ាស៊ីនកំពុងរង់ចាំការអនុម័ត", new_user: "អ្នកប្រើប្រាស់ថ្មី",
    h_ok: "បានតភ្ជាប់", h_demo: "ទិន្នន័យសាកល្បង", h_fail: "មានបញ្ហា",
    err_reach: "មិនអាចភ្ជាប់ទៅ {sys} — កំពុងព្យាយាមម្តងទៀត", err_generic: "មានបញ្ហា ({code}) — កំពុងព្យាយាមម្តងទៀត",
    err_retry: "យើងព្យាយាមម្តងទៀតដោយស្វ័យប្រវត្តិរៀងរាល់ ៣០ វិនាទី។",
    err_fix_staff: "ពិនិត្យប្រព័ន្ធនេះនៅក្នុង គ្រប់គ្រង → ការតភ្ជាប់។ ផ្នែកផ្សេងទៀតនៃទំព័រនៅតែដំណើរការ។",
    err_fix_client: "ក្រុម SOC របស់អ្នកក៏ឃើញបញ្ហានេះដែរ។ ផ្នែកផ្សេងទៀតនៃទំព័រនៅតែដំណើរការ។",
    plain_password_guessing: "មាននរណាម្នាក់ព្យាយាមទាយពាក្យសម្ងាត់នៅលើ {agent} ម្តងហើយម្តងទៀត។",
    plain_web_attack: "មាននរណាម្នាក់វាយប្រហារគេហទំព័រនៅលើ {agent} (ព្យាយាមចូលមូលដ្ឋានទិន្នន័យ)។",
    plain_web_scan: "មាននរណាម្នាក់ស្កេនគេហទំព័រនៅលើ {agent} ដើម្បីរកទំព័រលាក់កំបាំង។",
    plain_login_failed: "ការចូលប្រើជាច្រើនដងបានបរាជ័យនៅលើ {agent}។",
    plain_file_changed: "ឯកសារសំខាន់មួយបានផ្លាស់ប្តូរនៅលើ {agent}។",
    plain_account_changed: "គណនីអ្នកប្រើប្រាស់មួយត្រូវបានផ្លាស់ប្តូរនៅលើ {agent}។",
    plain_posture: "ការកំណត់សុវត្ថិភាពមួយត្រូវការកែនៅលើ {agent}។",
    plain_other: "{desc}",
    plain_count: "ការព្រមាន {n}", plain_count_1: "ការព្រមាន 1", plain_blocked: "យើងបានរារាំងអ្នកវាយប្រហារ {n} ដោយស្វ័យប្រវត្តិ។ អ្នកមិនចាំបាច់ធ្វើអ្វីទេ។",
  },
};

// Plain-language notes for MITRE techniques (our wording, not MITRE's).
const MEANING = {
  en: {
    T1110: "Someone is guessing passwords",
    "T1110.001": "Someone is trying many passwords, one after another",
    "T1021.004": "Someone is trying to log in remotely over SSH",
    T1190: "Attacking a public website or app",
    T1595: "Scanning the network or website for weak spots",
    "T1595.002": "Scanning the website for known weaknesses",
    "T1595.003": "Scanning the website with a wordlist to find hidden pages",
    T1078: "Someone signed in with a valid account",
    "T1548.003": "Someone used admin (sudo) rights",
    "T1565.001": "A stored file was changed",
    T1098: "An account's permissions or details were changed",
    T1484: "Policy or group settings were changed",
    "T1562.001": "A security tool was disabled or changed",
  },
  km: {
    T1110: "មាននរណាម្នាក់កំពុងទាយពាក្យសម្ងាត់",
    "T1110.001": "មាននរណាម្នាក់កំពុងសាកពាក្យសម្ងាត់ជាច្រើន ម្តងមួយៗ",
    "T1021.004": "មាននរណាម្នាក់ព្យាយាមចូលពីចម្ងាយតាម SSH",
    T1190: "វាយប្រហារគេហទំព័រ ឬកម្មវិធីសាធារណៈ",
    T1595: "ស្កេនបណ្តាញ ឬគេហទំព័រដើម្បីរកចំណុចខ្សោយ",
    "T1595.002": "ស្កេនគេហទំព័ររកចំណុចខ្សោយដែលគេស្គាល់",
    "T1595.003": "ស្កេនគេហទំព័រដោយប្រើបញ្ជីពាក្យ ដើម្បីរកទំព័រលាក់កំបាំង",
    T1078: "មាននរណាម្នាក់បានចូលដោយប្រើគណនីត្រឹមត្រូវ",
    "T1548.003": "មាននរណាម្នាក់បានប្រើសិទ្ធិអ្នកគ្រប់គ្រង (sudo)",
    "T1565.001": "ឯកសារដែលបានរក្សាទុកត្រូវបានផ្លាស់ប្តូរ",
    T1098: "សិទ្ធិ ឬព័ត៌មានគណនីត្រូវបានផ្លាស់ប្តូរ",
    T1484: "ការកំណត់គោលការណ៍ ឬក្រុមត្រូវបានផ្លាស់ប្តូរ",
    "T1562.001": "ឧបករណ៍សុវត្ថិភាពត្រូវបានបិទ ឬផ្លាស់ប្តូរ",
  },
};

// Lucide-style 24px stroke icons (one family, one stroke width).
const ICONS = {
  grid: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  bell: "M6 8a6 6 0 0112 0c0 7 3 9 3 9H3s3-2 3-9M10.3 21a1.94 1.94 0 003.4 0",
  folder: "M4 20h16a2 2 0 002-2V8a2 2 0 00-2-2h-7.9a2 2 0 01-1.7-.9l-.8-1.2A2 2 0 007.9 3H4a2 2 0 00-2 2v13a2 2 0 002 2z",
  zap: "M13 2L3 14h9l-1 8 10-12h-9z",
  route: "M6 19a3 3 0 100-6 3 3 0 000 6zM18 11a3 3 0 100-6 3 3 0 000 6zM9 16h6.5a3.5 3.5 0 000-7h-7a3.5 3.5 0 010-7H15",
  monitor: "M2 4h20v12H2zM8 20h8M12 16v4",
  users: "M16 21v-2a4 4 0 00-4-4H6a4 4 0 00-4 4v2M9 11a4 4 0 100-8 4 4 0 000 8zM22 21v-2a4 4 0 00-3-3.87M16 3.13a4 4 0 010 7.75",
  "chevron-left": "M15 18l-6-6 6-6",
  "chevron-right": "M9 18l6-6-6-6",
  "chevron-up": "M18 15l-6-6-6 6",
  "chevron-down": "M6 9l6 6 6-6",
  layers: "M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5",
  menu: "M4 6h16M4 12h16M4 18h16",
  x: "M18 6L6 18M6 6l12 12",
  sun: "M12 17a5 5 0 100-10 5 5 0 000 10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4",
  moon: "M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z",
  user: "M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2M12 11a4 4 0 100-8 4 4 0 000 8z",
  logout: "M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4M16 17l5-5-5-5M21 12H9",
  refresh: "M21 12a9 9 0 01-15.5 6.3L3 16M3 12a9 9 0 0115.5-6.3L21 8M21 3v5h-5M3 21v-5h5",
  clock: "M12 22a10 10 0 100-20 10 10 0 000 20zM12 6v6l4 2",
  search: "M11 19a8 8 0 100-16 8 8 0 000 16zM21 21l-4.35-4.35",
  external: "M18 13v6a2 2 0 01-2 2H5a2 2 0 01-2-2V8a2 2 0 012-2h6M15 3h6v6M10 14L21 3",
  "check-circle": "M22 11.1V12a10 10 0 11-5.9-9.1M22 4L12 14l-3-3",
  check: "M20 6L9 17l-5-5",
  "alert-triangle": "M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0zM12 9v4M12 17h.01",
  "alert-octagon": "M7.9 2h8.2L22 7.9v8.2L16.1 22H7.9L2 16.1V7.9zM12 8v4M12 16h.01",
  "alert-circle": "M12 22a10 10 0 100-20 10 10 0 000 20zM12 8v4M12 16h.01",
  info: "M12 22a10 10 0 100-20 10 10 0 000 20zM12 16v-4M12 8h.01",
  lock: "M5 11h14v10H5zM7 11V7a5 5 0 0110 0v4",
  unlock: "M5 11h14v10H5zM7 11V7a5 5 0 019.9-1",
  shield: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z",
  "shield-check": "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM9 12l2 2 4-4",
  "eye-off": "M17.9 17.9A10.1 10.1 0 0112 20C5 20 1 12 1 12a18.5 18.5 0 015.1-5.9M9.9 4.2A9.1 9.1 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.2 3.2M14.1 14.1a3 3 0 11-4.2-4.2M1 1l22 22",
  eye: "M1 12s4-8 11-8 11 8 11 8-4 8-11 8S1 12 1 12zM12 15a3 3 0 100-6 3 3 0 000 6z",
  radar: "M12 12l7-7M19.07 4.93A10 10 0 1022 12M16.24 7.76A6 6 0 1018 12M12 12h.01",
  workflow: "M3 3h6v6H3zM15 15h6v6h-6zM6 9v3a3 3 0 003 3h6",
  ban: "M12 22a10 10 0 100-20 10 10 0 000 20zM4.9 4.9l14.2 14.2",
  briefcase: "M2 7h20v14H2zM16 21V5a2 2 0 00-2-2h-4a2 2 0 00-2 2v16",
  send: "M22 2L11 13M22 2l-7 20-4-9-9-4z",
  flask: "M9 3h6M10 3v6L4.5 19a1.5 1.5 0 001.3 2h12.4a1.5 1.5 0 001.3-2L14 9V3M7 15h10",
  plus: "M12 5v14M5 12h14",
  "arrow-up": "M12 19V5M5 12l7-7 7 7",
  "arrow-down": "M12 5v14M19 12l-7 7-7-7",
  "arrow-updown": "M7 15l5 5 5-5M7 9l5-5 5 5",
  terminal: "M4 17l6-6-6-6M12 19h8",
  file: "M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8zM14 2v6h6",
  key: "M21 2l-2 2m-7.6 7.6a5.5 5.5 0 11-7.8 7.8 5.5 5.5 0 017.8-7.8zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4",
  globe: "M12 22a10 10 0 100-20 10 10 0 000 20zM2 12h20M12 2a15 15 0 010 20M12 2a15 15 0 000 20",
};

let lang = "en", token = null, me = null, demo = false;
const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";
const t = (k) => (T[lang] && T[lang][k]) || T.en[k] || k;
function tf(k, vars) {
  return t(k).replace(/\{(\w+)\}/g, (_, v) => (vars && vars[v] != null ? vars[v] : ""));
}
function meaning(id) { return (MEANING[lang] && MEANING[lang][id]) || MEANING.en[id] || null; }

function svg(tag, attrs, parent) {
  const e = document.createElementNS(NS, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (parent) parent.appendChild(e);
  return e;
}
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}
function icon(name, cls) {
  const s = svg("svg", { class: "i" + (cls ? " " + cls : ""), viewBox: "0 0 24 24", "aria-hidden": "true", focusable: "false" });
  svg("path", { d: ICONS[name] || ICONS.info }, s);
  return s;
}
function hydrateIcons(root) {
  (root || document).querySelectorAll("svg[data-icon]").forEach((s) => {
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("aria-hidden", "true");
    s.setAttribute("focusable", "false");
    s.replaceChildren();
    svg("path", { d: ICONS[s.dataset.icon] || ICONS.info }, s);
  });
}
function setIcon(svgEl, name) { svgEl.dataset.icon = name; hydrateIcons(svgEl.parentNode); }

// ---------------------------------------------------------------- time & numbers
function parseTs(s) {
  if (s == null) return null;
  if (typeof s === "number") return new Date(s);
  const d = new Date(String(s).replace(/([+-]\d{2})(\d{2})$/, "$1:$2"));
  return isNaN(d) ? null : d;
}
const locale = () => "en-GB";  // same digits and date order in EN and KM (same box widths)
function fixTime(s) {
  const d = parseTs(s);
  return d ? d.toLocaleString(locale(), { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" }) : "";
}
function hhmm(s) {
  const d = parseTs(s);
  return d ? d.toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit", hourCycle: "h23" }) : "";
}
function relTime(s) {
  const d = parseTs(s);
  if (!d) return "";
  const sec = Math.max(0, Math.round((Date.now() - d.getTime()) / 1000));
  if (sec < 60) return t("rel_now");
  if (sec < 3600) return tf("rel_min", { n: Math.round(sec / 60) });
  if (sec < 86400) return tf("rel_hour", { n: Math.round(sec / 3600) });
  return tf("rel_day", { n: Math.round(sec / 86400) });
}
function duration(a, b) {
  const x = parseTs(a), y = parseTs(b);
  if (!x || !y) return "—";
  const s = Math.max(0, Math.round((y - x) / 1000));
  return s < 60 ? s + " s" : Math.floor(s / 60) + " min " + (s % 60) + " s";
}
const nf = (n) => (n == null ? "—" : Number(n).toLocaleString(locale()));

// ---------------------------------------------------------------- severity
const SEV_ICON = { critical: "alert-octagon", high: "alert-triangle", medium: "alert-circle", low: "info" };
function sevKey(n) { n = Number(n) || 0; return n >= 12 ? "critical" : n >= 9 ? "high" : n >= 7 ? "medium" : "low"; }
function levelClass(n) { return { critical: "crit", high: "high", medium: "med", low: "low" }[sevKey(n)]; }
function sevBadge(level, opts) {
  const k = typeof level === "string" ? level : sevKey(level);
  const bare = typeof level !== "number" || (opts && opts.noLevel);
  const b = el("span", "badge sev-" + k + (bare && !(opts && opts.count) ? " bare" : ""));
  b.title = t(k) + (typeof level === "number" ? " · " + level : "");
  b.appendChild(icon(SEV_ICON[k]));
  b.appendChild(el("span", "", t(k)));
  if (typeof level === "number" && !(opts && opts.noLevel)) b.appendChild(el("span", "lvl", String(level)));
  return b;
}
function thSev(n) { return { 1: "low", 2: "medium", 3: "high", 4: "critical" }[n] || "low"; }

// ---------------------------------------------------------------- i18n
function applyLang() {
  document.documentElement.lang = lang;
  document.querySelectorAll("[data-i]").forEach((e) => { e.textContent = t(e.dataset.i); });
  document.querySelectorAll("[data-i-aria]").forEach((e) => { e.setAttribute("aria-label", t(e.dataset.iAria)); });
  document.querySelectorAll("[data-i-ph]").forEach((e) => { e.placeholder = t(e.dataset.iPh); });
  document.querySelectorAll("[data-i-title]").forEach((e) => { e.title = t(e.dataset.iTitle); });
  document.querySelectorAll(".js-lang").forEach((b) => {
    b.textContent = lang === "en" ? "ខ្មែរ" : "EN";
    b.setAttribute("aria-label", lang === "en" ? "ភាសាខ្មែរ" : "English");
    b.title = lang === "en" ? "ភាសាខ្មែរ (Khmer)" : "English";
    b.lang = lang === "en" ? "km" : "en";
  });
}
function store(k, v) { try { localStorage.setItem("broyat." + k, v); } catch (e) { /* private mode */ } }
function stored(k) { try { return localStorage.getItem("broyat." + k); } catch (e) { return null; } }

// ---------------------------------------------------------------- theme
function currentTheme() { return document.documentElement.dataset.theme || "dark"; }
function setTheme(th, save) {
  document.documentElement.dataset.theme = th;
  document.querySelectorAll(".js-theme svg").forEach((s) => { s.dataset.icon = th === "dark" ? "sun" : "moon"; });
  hydrateIcons(document.querySelector(".login-tools"));
  document.querySelectorAll(".js-theme").forEach((b) => hydrateIcons(b));
  if (save) store("theme", th);
}
function initTheme() {
  let th = stored("theme");
  if (th !== "dark" && th !== "light") {
    th = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }
  setTheme(th, false);
}

// ---------------------------------------------------------------- API
class ApiError extends Error {
  constructor(status, detail) { super(detail || "HTTP " + status); this.status = status; this.detail = detail; }
}
async function api(path, opts) {
  const o = opts || {};
  const r = await fetch(path, { ...o, headers: { ...(o.headers || {}), Authorization: "Bearer " + token } });
  if (r.status === 401) { logout(); throw new Error("expired"); }
  return r;
}
async function getJSON(path) {
  let r;
  try { r = await api(path); } catch (e) {
    if (e.message === "expired") throw e;
    throw new ApiError(0, null);
  }
  let body = null;
  try { body = await r.json(); } catch (e) { /* no body */ }
  if (!r.ok) throw new ApiError(r.status, body && typeof body.detail === "string" ? body.detail : null);
  return body;
}
function errText(err) {
  if (err && err.detail) {
    const m = /^Can't reach (.+)$/.exec(err.detail);
    if (m) return tf("err_reach", { sys: m[1] });
    const m2 = /^(.+?) (returned an error|sent a response)/.exec(err.detail);
    if (m2) return tf("err_reach", { sys: m2[1] });
    return err.detail + " — " + tf("err_generic", { code: err.status }).split(" — ")[1];
  }
  if (err && err.status === 0) return t("neterr");
  return tf("err_generic", { code: err && err.status ? err.status : "?" });
}

// ---------------------------------------------------------------- widget states
const W = {
  loading(box, kind) {
    const s = el("div", "skel" + (kind === "kpi" ? " kpi-skel" : ""));
    s.setAttribute("aria-busy", "true");
    s.setAttribute("aria-label", "Loading");
    const n = kind === "kpi" ? 1 : kind === "chart" ? 6 : 5;
    for (let i = 0; i < n; i++) s.appendChild(el("i"));
    if (!box.dataset.loaded) box.replaceChildren(s);
  },
  empty(box, msgKey) {
    const s = el("div", "state empty");
    s.appendChild(icon("check-circle"));
    s.appendChild(el("p", "", t(msgKey)));
    box.replaceChildren(s);
    box.dataset.loaded = "1";
  },
  error(box, err) {
    if (err && err.message === "expired") return;
    const s = el("div", "state error");
    s.setAttribute("role", "status");
    s.appendChild(icon("alert-triangle"));
    s.appendChild(el("p", "", errText(err)));
    s.appendChild(el("p", "muted", t("err_retry") + " " + t(isStaff() ? "err_fix_staff" : "err_fix_client")));
    box.replaceChildren(s);
    delete box.dataset.loaded;
  },
  data(box, ...nodes) {
    box.replaceChildren(...nodes);
    box.dataset.loaded = "1";
  },
};
async function widget(box, path, render, opts) {
  const o = opts || {};
  W.loading(box, o.kind);
  try {
    const data = await getJSON(path);
    if (o.isEmpty && o.isEmpty(data)) { W.empty(box, o.empty); return data; }
    render(data);
    box.dataset.loaded = "1";
    return data;
  } catch (e) {
    W.error(box, e);
    return null;
  }
}

// ---------------------------------------------------------------- drawer
let lastFocus = null;
function openDrawer(opts) {
  if ($("drawer").classList.contains("hide")) lastFocus = document.activeElement;  // keep the opener across prev/next
  $("d-title").textContent = opts.title || "";
  const pill = $("d-pill");
  pill.replaceChildren();
  if (opts.pill) pill.appendChild(opts.pill);
  $("d-body").replaceChildren(...(opts.body || []));
  const d = $("drawer"), s = $("scrim");
  d.classList.remove("hide"); s.classList.remove("hide");
  requestAnimationFrame(() => { d.classList.add("show"); s.classList.add("show"); });
  if (!$("drawer").contains(document.activeElement)) $("d-close").focus();
}
function closeDrawer() {
  const d = $("drawer"), s = $("scrim");
  $("d-prev").classList.add("hide"); $("d-next").classList.add("hide");
  if (d.classList.contains("hide")) return;
  d.classList.remove("show"); s.classList.remove("show");
  setTimeout(() => { d.classList.add("hide"); s.classList.add("hide"); }, 200);
  if (lastFocus && document.contains(lastFocus)) lastFocus.focus();
}
function trapFocus(container, ev) {
  if (ev.key !== "Tab") return;
  const f = [...container.querySelectorAll("button,a[href],input,select,textarea,[tabindex]:not([tabindex='-1'])")]
    .filter((x) => !x.disabled && x.offsetParent !== null);
  if (!f.length) return;
  const first = f[0], last = f[f.length - 1];
  if (ev.shiftKey && document.activeElement === first) { ev.preventDefault(); last.focus(); }
  else if (!ev.shiftKey && document.activeElement === last) { ev.preventDefault(); first.focus(); }
}

// ---------------------------------------------------------------- confirm modal (never window.confirm)
function confirmModal(opts) {
  return new Promise((resolve) => {
    const m = $("modal"), ok = $("m-ok"), cancel = $("m-cancel");
    const prev = document.activeElement;
    $("m-title").textContent = opts.title || "";
    const text = $("m-text");
    text.replaceChildren(typeof opts.text === "string" ? el("p", "muted", opts.text) : opts.text);
    ok.textContent = opts.ok || "OK";
    ok.className = "btn " + (opts.danger === false ? "primary" : "danger solid");
    cancel.textContent = opts.cancel || t("cancel");
    m.classList.remove("hide");
    requestAnimationFrame(() => m.classList.add("show"));
    cancel.focus();  // the safe choice has the focus
    function done(v) {
      m.classList.remove("show");
      setTimeout(() => m.classList.add("hide"), 150);
      ok.removeEventListener("click", yes); cancel.removeEventListener("click", no);
      m.removeEventListener("keydown", key); m.removeEventListener("click", outside);
      if (prev && document.contains(prev)) prev.focus();
      resolve(v);
    }
    const yes = () => done(true), no = () => done(false);
    const key = (ev) => { if (ev.key === "Escape") { ev.stopPropagation(); no(); } else trapFocus(m, ev); };
    const outside = (ev) => { if (ev.target === m) no(); };
    ok.addEventListener("click", yes); cancel.addEventListener("click", no);
    m.addEventListener("keydown", key); m.addEventListener("click", outside);
  });
}

function toast(msg, kind) {
  const n = el("div", "toast " + (kind || "ok"));
  n.setAttribute("role", "status");
  n.appendChild(icon(kind === "bad" ? "alert-triangle" : "check-circle"));
  n.appendChild(el("span", "", msg));
  $("toasts").appendChild(n);
  setTimeout(() => n.remove(), 5000);
}

// ---------------------------------------------------------------- router & refresh
const PAGES = ["overview", "alerts", "incidents", "response", "story", "machines", "admin"];
const STAFF_PAGES = ["incidents", "response", "story"];
const LOADERS = {};       // pages.js registers page loaders here
let current = "overview", routeArg = null, refreshTimer = null;
const isStaff = () => me && (me.role === "admin" || me.role === "analyst");
const isAdmin = () => me && me.role === "admin";
const clientName = () => $("client").value;
const encClient = () => encodeURIComponent(clientName());

function allowedPage(p) {
  if (!PAGES.includes(p)) return false;
  if (STAFF_PAGES.includes(p) && !isStaff()) return false;
  if (p === "admin" && !isAdmin()) return false;
  return true;
}
function route() {
  const [h, arg] = location.hash.slice(1).split("/");
  current = allowedPage(h) ? h : "overview";
  routeArg = arg ? decodeURIComponent(arg) : null;
  if (h && !allowedPage(h)) history.replaceState(null, "", "#overview");
  PAGES.forEach((p) => $("page-" + p).classList.toggle("on", p === current));
  document.querySelectorAll(".nav a").forEach((a) => {
    if (a.dataset.page === current) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  document.title = t("nav_" + current) + " · Broyat SOC";
  document.body.classList.remove("nav-open");
  $("menu-btn").setAttribute("aria-expanded", "false");
  loadPage();
}
function loadPage() {
  if (!token) return;
  const fn = LOADERS[current];
  if (fn && (clientName() || current === "story" || current === "admin")) fn(routeArg);
  stampUpdated();
}
function stampUpdated() {
  $("updated-at").textContent = new Date().toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
  $("updated").classList.toggle("paused", document.hidden);
}
function startRefresh() {
  clearInterval(refreshTimer);
  refreshTimer = setInterval(() => { if (!document.hidden && token) loadPage(); }, 30000);
}

// ---------------------------------------------------------------- session
async function login(ev) {
  ev.preventDefault();
  $("err").textContent = "";
  const u = $("u").value.trim(), p = $("p").value;
  if (!u || !p) { $("err").textContent = t("bad"); return; }
  let r;
  try { r = await fetch("/login", { method: "POST", body: new URLSearchParams({ username: u, password: p }) }); }
  catch (e) { $("err").textContent = t("neterr"); return; }
  if (r.status === 429) {
    const secs = parseInt(r.headers.get("Retry-After") || "0", 10);
    $("err").textContent = secs ? tf("locked_for", { n: Math.max(1, Math.ceil(secs / 60)) }) : t("locked");
    return;
  }
  if (!r.ok) { $("err").textContent = t("bad"); return; }
  token = (await r.json()).access_token;
  $("p").value = "";
  try { await start(); } catch (e) { $("err").textContent = t("neterr"); }
}
function logout() {
  token = null; me = null;
  clearInterval(refreshTimer);
  closeDrawer();
  document.querySelectorAll("[data-loaded]").forEach((b) => { delete b.dataset.loaded; b.replaceChildren(); });
  document.body.classList.remove("is-admin", "is-staff", "is-client");
  $("app-view").classList.add("hide");
  $("login-view").classList.remove("hide");
  $("user-pop").classList.add("hide");
  $("u").focus();
}
async function loadConfig() {
  try {
    const r = await fetch("/config");
    demo = !!(await r.json()).demo;
  } catch (e) { demo = false; }
  $("demo-badge").classList.toggle("hide", !demo);
}
async function start() {
  me = await getJSON("/me");
  const clients = await getJSON("/clients");
  const sel = $("client");
  const keep = stored("client");
  sel.replaceChildren();
  clients.filter((c) => c.name !== "default").forEach((c) => {
    const o = el("option", "", c.display || c.name);
    o.value = c.name;
    sel.appendChild(o);
  });
  const single = sel.options.length === 1;
  document.querySelector(".client-pick").classList.toggle("single", single);
  $("client-name").textContent = single ? sel.options[0].textContent : "";
  if (keep && [...sel.options].some((o) => o.value === keep)) sel.value = keep;
  else {  // first visit: the client with the most machines
    const best = clients.filter((c) => c.name !== "default").sort((a, b) => (b.agents || 0) - (a.agents || 0))[0];
    if (best) sel.value = best.name;
  }
  document.body.classList.toggle("is-admin", me.role === "admin");
  document.body.classList.toggle("is-staff", me.role === "admin" || me.role === "analyst");
  document.body.classList.toggle("is-client", me.role === "client");
  $("who").textContent = me.username;
  $("who-name").textContent = me.username;
  $("who-role").textContent = me.role;
  $("login-view").classList.add("hide");
  $("app-view").classList.remove("hide");
  route();
  startRefresh();
}

// ---------------------------------------------------------------- wiring
function toggleUserMenu(force) {
  const pop = $("user-pop"), b = $("user-btn");
  const open = force != null ? force : pop.classList.contains("hide");
  pop.classList.toggle("hide", !open);
  b.setAttribute("aria-expanded", String(open));
}
document.addEventListener("DOMContentLoaded", () => {
  hydrateIcons();
  lang = stored("lang") === "km" ? "km" : "en";
  initTheme();
  applyLang();
  if (stored("nav") === "collapsed") document.body.classList.add("nav-collapsed");
  loadConfig();

  $("login-form").addEventListener("submit", login);
  $("pw-toggle").addEventListener("click", () => {
    const show = $("p").type === "password";
    $("p").type = show ? "text" : "password";
    $("pw-toggle").setAttribute("aria-pressed", String(show));
    setIcon($("pw-toggle").querySelector("svg"), show ? "eye-off" : "eye");
  });
  $("out").addEventListener("click", logout);
  $("refresh").addEventListener("click", loadPage);
  $("client").addEventListener("change", () => {
    store("client", clientName());
    document.querySelectorAll("[data-loaded]").forEach((b) => { delete b.dataset.loaded; });
    loadPage();
  });
  document.querySelectorAll(".js-theme").forEach((b) => b.addEventListener("click", () => {
    setTheme(currentTheme() === "dark" ? "light" : "dark", true);
    if (token) loadPage();  // charts re-read their colours
  }));
  document.querySelectorAll(".js-lang").forEach((b) => b.addEventListener("click", () => {
    lang = lang === "en" ? "km" : "en";
    store("lang", lang);
    applyLang();
    if (token) { document.querySelectorAll("[data-loaded]").forEach((x) => { delete x.dataset.loaded; }); route(); }
  }));
  $("nav-toggle").addEventListener("click", () => {
    const c = document.body.classList.toggle("nav-collapsed");
    store("nav", c ? "collapsed" : "open");
  });
  $("menu-btn").addEventListener("click", () => {
    const open = document.body.classList.toggle("nav-open");
    $("menu-btn").setAttribute("aria-expanded", String(open));
    $("scrim").classList.toggle("hide", !open);
    $("scrim").classList.toggle("show", open);
    if (open) document.querySelector(".nav a").focus();
  });
  $("user-btn").addEventListener("click", (ev) => { ev.stopPropagation(); toggleUserMenu(); });
  document.addEventListener("click", (ev) => { if (!ev.target.closest(".usermenu")) toggleUserMenu(false); });
  $("d-close").addEventListener("click", closeDrawer);
  $("scrim").addEventListener("click", () => {
    if (document.body.classList.contains("nav-open")) {
      document.body.classList.remove("nav-open");
      $("scrim").classList.add("hide"); $("scrim").classList.remove("show");
    } else closeDrawer();
  });
  $("drawer").addEventListener("keydown", (ev) => trapFocus($("drawer"), ev));
  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape") return;
    if (!$("modal").classList.contains("hide")) return;
    toggleUserMenu(false);
    if (document.body.classList.contains("nav-open")) { $("menu-btn").click(); return; }
    closeDrawer();
  });
  window.addEventListener("hashchange", route);
  document.addEventListener("visibilitychange", () => {
    $("updated").classList.toggle("paused", document.hidden);
    if (!document.hidden && token) loadPage();  // catch up right away when the tab comes back
  });
  $("u").focus();
});
