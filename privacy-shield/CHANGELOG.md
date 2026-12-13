## [Unreleased]

## [1.9.8] - 2026-12-13

- **feat(ops t_c0a50b6f) — Dashboard-Controls: keyless-Fallback sichtbar machen**: der
  Production-Fallback in `config.py` erzwingt `enabled=False` NACH dem config-Merge, wenn
  `PRIVACY_SHIELD_KEY` unauflösbar ist — der Desktop-Toggle „Plugin enabled" sah aus wie ein
  Save, der nie klebt. `dashboard/plugin_api.py::get_config` liefert jetzt `disabled_reason`
  (statisch, ohne Key-Existenz-Orakel per agent-smith Review t_c55ac7f5 F1);
  `desktop/plugin.js` rendert ihn als Status-Hinweis. Commits: 4f50e76, 58400f0.
  Reviews: orakel t_d1ace9ec (REQUEST_CHANGES→F-A1: Text ursachenagnostisch, F-A3:
  Regressiontests — beides in diesem Delta), agent-smith t_c55ac7f5 (REQUEST_CHANGES→F1:
  kein Key-Existenz-Oracle), sysadmin t_a0649b58 (APPROVE), seraph t_e31f852a
  (BLOCKER→F1 default-.env-Key nachgereicht, F4 chmod 600 auf .env-Backups, F2 semantisch
  verifiziert; F3 Kommentarverlust + F6 Rotation-Runbook als Host-Tickets).
- **fix(review t_c55ac7f5 F3) — atomar/gelockter Config-Write**: `_write_user_overrides()`
  serialisiert den RMW-Zyklus mit `fcntl.flock` und publishes via tempfile + `os.replace`
  (Commit 0ff9dd9; Wave-2-Delta-Verifikation agent-smith t_119b9b59: 2×100-Iter-PoC
  200/200 Keys, Lost-Update im Alt-Pattern reproduziert, Suite 1149p/7s).
- **fix(Issue #5) — BIC-Blocklist-Delta: SNAPSHOT + Reporter-Compound-Words**
  (Reporter thegreatjayiman, 20.11.2026): 33/34 Wörter der Reporter-Liste
  waren auf v1.9.7 (main b8325c0) bereits blockiert (Word-Blocklist oder
  ISO-3166-Country-Check); das einzige Leak war SNAPSHOT (Positionen 5–6 =
  "SH" = Saint Helena, gültiger Country-Code) — ergänzt in
  `_BIC_COMMON_WORDS`; MANIFEST und ENDPOINT zusätzlich als
  Regressions-Insurance. Ferner führt der `scan_types()`-Fast-Pfad dasselbe
  ISO-9362-Token-Gate (`_is_valid_bic_token`) aus wie `scan()` —
  präexistierender FP seit v1.9.5 (ec49aa2) für reine Uppercase-Wörter
  (bic/swift_code). Tests: `tests/test_issue5_bic_false_positives.py`
  (4 neue Regressions-Tests, 7 echte Reporter-BICs bleiben maskiert).
  Commit a343a56. Provenienz: Issue #5, Reporter-Verifikation
  thegreatjayiman; Reviews: orakel t_d0f037c7 (REQUEST_CHANGES → F1
  Text-Korrigendum: `SNAPSHOT[4:6] == "SH"` = Saint Helena, nicht Senegal,
  umgesetzt) + Delta-Re-Review t_ab5780e4 (APPROVE, byte-exakter
  Scope-Proof), seraph t_2724d463 (APPROVE). Suite 1157 passed / 7 skipped.

## [1.9.7] - 2026-11-21

- **fix(Issue #9) — HERMES_HOME-aware Audit-Sink-Defaults + Out-of-Home-
  Warn-Guard**: der un-pinned Default von `audit_log_path` und
  `audit_jsonl_path` hardcoded `profiles/default` — ein stiller
  Profil-Claim, auf dem Shared-Gateway (eine Plugin-Instanz, alle Profile,
  single identity) faktisch falsch: 8,3 MB Log landeten im Workspace eines
  fremden Profils. Neuer Vertrag:

  - **Default-Resolver**: beide Sinks lösen un-pinned auf
    `$HERMES_HOME/privacy-shield.log` bzw.
    `$HERMES_HOME/privacy-shield-audit.jsonl` (neutraler Fleet-Root).
    `HERMES_HOME` unset → `~/.hermes/` (identisch zum Config-Merge-Fallback).
  - **Warn-Guard** (`log_utils.warn_sink_outside_hermes_home`, aufgerufen an
    beiden Sinks pro Plugin-Init): resolvierter Zielpfad außerhalb
    `$HERMES_HOME` → EINE lautstark-klar WARNING, **fail-open** (weiter
    schreiben, aber sichtbar); innerhalb → still.
  - **Precedence jetzt dokumentiert + getestet**: env
    (`PRIVACY_SHIELD_AUDIT_LOG_PATH`/`..._JSONL_PATH`) > config.yaml-Merge >
    Default. Der Merge läuft in `load_config` JETZT VOR dem Env-Block —
    vorher überschrieb config.yaml lautlos jede Env-Isolation (orakel B2).
  - **Regression**: `tests/test_issue9_log_defaults.py` (Set/Unset
    `$HERMES_HOME`-Resolution, config-pinned-gewinnt, env-gewinnt-über-Merge,
    Warn-Guard trigger/Silent, Plugin-Init-Integration). Conftest-Sinks
    (Issue-#8-Layer-1) wandern mit: Test-Deployments pinnen jetzt unter der
    Fake-`HERMES_HOME`, wie Produktion — nur echt außerhalb liegende Sinks
    warnen.

  **Migration (Store-User)**: Werte, die in `config.yaml` unter
  `plugins.entries.privacy-shield` oder via Env-Variable gepinnt sind,
  bleiben exakt wirksam. Nur der un-pinned Default ändert sich: vorher
  `~/.hermes/profiles/default/workspace/...`, jetzt
  `$HERMES_HOME/privacy-shield.log` (+ `privacy-shield-audit.jsonl`).
  Ein nicht-gepinnter Bestandspfad unter `profiles/default/workspace/`
  wird nicht kopiert — wer die Historie weiterverwenden will, verschiebt
  die Datei einmalig an den neuen Default-Ort; der Warn-Guard markiert
  jedes Sink außerhalb `$HERMES_HOME` lautstark. Desktop-Controls- und
  Dashboard-Defaults (`plugin.yaml`, `dashboard/plugin_api.py`,
  `rotating_log.DEFAULT_LOG_PATH`) spiegeln den neuen Root.
- **Wave-2-Review-Schuss (seraph F1)**: der no-arg-Fallback von
  `AuditLogger.__init__` (aufgerufen von `dashboard/plugin_api.py`) schrieb
  noch ins Legacy-`profiles/default/workspace` — stille Audit-Bifurkation
  neben dem config-pinning-Ziel. Fallback löst jetzt identisch unter
  `$HERMES_HOME` (`HERMES_HOME` unset → `~/.hermes/`); explizite Pfade
  gewinnen wie gehabt. Regressionstests in `test_issue9_log_defaults.py`
  (`TestAuditLoggerFallback`).

## [1.9.6] - 2026-11-21

- **fix(Issue #8) — Test-Isolation über Init-Zeit-Attaches (6-Layer-Design nach
  orakel t_f0434d31)**: Test-Fixture-Output landete im Production-Operator-Log
  (`profiles/default/.../privacy-shield.log`; 938 Fixture-Zeilen auf dieser
  Maschine, 11.11.–20.11., vom Monitor als 325 Alerts fehlgelesen). Die
  Diagnose „Handler attached at import" war empirisch falsch (0 Handler nach
  Package-Import) — das reale Leck läuft am Plugin-INIT über drei Kanäle:
  **B1** direct-config-Attach (Dataclass-Defaults sind env-blind, Idempotenz
  friert den ersten Attach für die Session ein), **B2** user-config.yaml-Merge
  schlägt jede conftest-Env-Isolation, **B3** ambient-Env überlebt
  `setdefault`. Die Layer:

  - **L1 conftest** (`tests/conftest.py`, `pytest_configure` `trylast` —
    nach dem pytest-Tempdir-Plugin, damit die Fake-HOME-Isolation auf dieselbe
    Session-Basetemp landet wie `tmp_path`): Fake-`HOME`/`HERMES_HOME`-
    Redirect (deckt alle `expanduser`-Sinks + B2 atomar ab), HARD-SET von
    `PRIVACY_SHIELD_AUDIT_LOG_PATH`/`AUDIT_JSONL_PATH` (das
    setdefault-Retinieren ist abgelöst — Design-Änderung, B3), Dummy-
    `RESTORE_CHAT_ID` (kein
    `pass`-Secret-Store-Subprocess aus der Dataclass-Default-Factory), Scrub
    der ambienten Doctor-Kanäle (`WORKSHOP`, `KEY_FILE`, `REASONING_*`,
    `STORAGE_MODE`, `MODE`, `LOG_JSON`).
  - **L2 in-package Guard**: `attach_rotating_handler` verweigert fail-closed
    jeden Attach, dessen Pfad bei gesetztem
    `PRIVACY_SHIELD_TEST_SINK_BASE` nicht unter der Pytest-Basetemp liegt.
    Produktionsverhalten unverändert (Guard inaktiv ohne Env-Contract).
  - **L3 Assertion**: autouse, function-scoped, assertiert pro Test, dass
    alle `privacy_shield*`-Rotating-Handler unter der Basetemp bleiben;
    `pytest_sessionfinish`-Belt meldet Restverstöße.
  - **L4 B1-Sites**: direct-config-Plugin-Helper setzen Sinks jetzt
    explizit über das neue Fail-closed-Seam `tests/_ps_test_isolation.py`
    (`set_direct_config_sinks`) — orakel-B1-Liste: red_team-Seal-Team,
    restore_miss_v176, fix_1e (+5 Sites). Zusätzlich gefasst beim Weg:
    `test_dashboard_api` schrieb `HERMES_HOME` ohne Restore in die Session.
  - **L5 doctor**: Stage-3-Subprocess erhält geschrubbte Env (belt).
  - **L6 JSONL**: `AuditLogger`-Init (mkdir+chmod 700 am Init) von Fake-HOME
    gedeckt und explizit getestet (`test_suite_log_isolation.py`).

  Regression: `tests/test_suite_log_isolation.py` (20 Tests, Suite-Niveau);
  `test_test_log_isolation.setdefault`-Test intentional umgeschrieben
  (Semantikwechsel dokumentiert, kein stiller Delete). Voll-Suite 1132
  passed / 6 skipped mit Null neuen Zeilen in Production-Sinks (Vorher/
  Nachher-`sha256` im Task-Workspace).

## [1.9.5] - 2026-11-19

- **fix(Issue #6) — Doppel-Ausgabe im restore-Modus (`transform_is_inline`)**:
  die `transform_llm_output`-Rewrite gibt bei Inline-Substitution (Token-Restore
  mitten im Text, kein Prefix-Extension-Fall) zusätzlich das Signal
  `transform_is_inline=True` zurück — ein `str`-Subclass, der den
  Upstream-Transform-Contract („first non-empty string wins", hooks.md) nicht
  bricht. Ältere Cores ignorieren das Attribut harmlos (Verhalten unverändert);
  Cores mit Issue-6-Kern-Patch unterdrücken damit den doppelten Reprint der
  bereits gestreamten Kopie im CLI.

- **fix(Issue #5) — BIC-Detektor False-Positives**: der BIC/SWIFT-Detektor
  validiert Kandidaten jetzt nach ISO 9362: strikt 8 oder 11 Zeichen,
  ISO-3166-1-alpha-2-Ländercode an Position 5-6, kuratierte Wort-Ausschluss-
  liste für gewöhnliche Uppercase-Wörter (83%-FP-Baseline aus dem Issue) und
  optional konfigurierbare Kontext-Cues (`bic_context_cues` /
  `bic_cue_window`, Default: aus). Der Gate greift auf beiden Emissionstypen
  (`bic` und `swift_code`).
- **fix(Issue #5) — Delegated-Transit-Korruption**: der Delegations-Kanal
  (`platform="subagent"`, von delegate_tool gesetzt) ist jetzt verlässlicher
  Restore-Kanal (`DELEGATED_TRANSIT_CHANNELS` + Bare-Default in
  `restore_allowed_channels`). Restore-Misses im Transit sind verlustfrei:
  Token bleibt verbatim statt des destruktiven Restore-Miss-Platzhalters.
  User-facing-Kanäle und Egress-Kanäle unverändert.

- **Asymmetrie-Statement (Secret-Routen, bewusst)**: injection-shield behielt
  für den Alert-Pfad einen eigenen Env-Token-Fallback (opt-in Telegram-Token
  eines Drittdienstes, funktioniert auch Hermes-frei); privacy-shield
  entfernte die Key-Env-Route komplett (Review F1). Die Secret-Klassen sind
  unterschiedlich sensibel und werden bewusst unterschiedlich behandelt —
  nicht symmetrisches Verhalten zwischen beiden Plugins erwarten.

## [1.9.4] - 2026-11-19

### Issue #7: Reasoning-Redaktion — readonly-Fall als Primärpfad + lauter Doppelversagen-Pfad

- **Read-only-Property ist PRIMÄRPFAD** (Issue #7, Ask 1): bei erkannten
  read-only-Properties (qwen via llama.cpp:
  `NormalizedResponse.reasoning_content` ist eine Property ohne `fset`
  über `provider_data`, agent/transports/types.py:80-87) schreibt die
  dict-Synthese (`provider_data`, sonst `model_extra`) als Primärpfad;
  `setattr` wird nur noch als Rückfallebene versucht. Ergebnis: kein
  pro-Turn setattr-Miss, kein pro-Turn `reasoning_redaction_fallback`-
  Event, keine WARNING mehr für dieses erwartete Shape (Debug-Niveau).
- **Schreibpfad-Audit**: das `reasoning_redaction_applied`-Event führt
  neu `write_methods` (field → `setattr` / `provider_data_dict` /
  `model_extra`); das per-Turn `reasoning_redaction_fallback`-Event
  (Smith M-002) bleibt nur für UNERWARTETE Fallbacks (nicht-readonly-
  erkannte Shapes, z.B. `__setattr__`-verweigernde SDK-Objekte).
- **Doppelversagen ist laut** (Issue #7, Ask 2): schlägt sowohl der
  Attribut-Write als auch jede dict-Synthese fehl, erzeugt Privacy-Shield
  das Audit-Event `reasoning_redaction_failed` (ersetzt
  `reasoning_redaction_bypass`) plus ERROR-Log; keine Credentials/
  Klartext-PII in Event oder Log.
- **Block statt Bypass**: für so gemerkte Sessions (bounded Registry,
  purge bei Session-Ende) ersetzt `post_llm_call`/conversation_history
  unredigierte Reasoning-Texte durch den
  `REASONING_BLOCKED_PLACEHOLDER` = `[reasoning-blocked: redaction_failed]`
  statt zu tokenisieren — weder Raw-PII noch Restore-Token werden
  durchgereicht, das Restore-Mapping bleibt für erfolgreich redigierte
  Inhalte unberührt.
- **Grenze (plugin-only, dokumentiert)**: der `post_api_request`-Hook hat
  keinen Veto-Vertrag (reine Notifications, Core-Callsite
  `agent/turn_response_intake.py:_fire_post_api_request_hook`,
  `invoke_hook` in `hermes_cli/lifecycle.py`); Core-seitige Leser des
  unredigierten Blocks (state.db-Persist-Zeile, Desktop-thinking-Event)
  sind aus der Plugin-Sphäre nicht abzuschneiden. Der laute
  `reasoning_redaction_failed`-Event ist hierfür der vorgesehene
  Monitoring-Anker.
- Neue Testsuite: qwen/llama.cpp-readonly-Simulation (exaktes
  NormalizedResponse-Surrogat), Doppelversagen (sealed object),
  unerwarteter Fallback (guarded object), Block-Weiterleitung,
  Registry-Purge (6 Issue-#7-Tests in test_reasoning_pre_intake.py).

## [1.9.3] - 2026-11-11

### Round-2-Review-Fixes (teknium/Smith, PR #150309): Staged-Shield-Multiplex-Sicherheit + Konfig-Säuberung

- **Staged-Shield-Dict keyed by turn_id** (teknium Item 1): bounded 64,
  newest-wins, purge je Session-Ende — statt Single-Slot. Cross-Session-
  Kontamination im Multiplex-Gateway geschlossen. Mehr-Session-Race- +
  Bounded-Dict-Regressionstests.
- **Eviction ist jetzt fail-closed** (Smith Blocker-1): ein evicteter/
  fehlender Staged-Entry degradiert die Middleware zu einem Live-only-
  Standalone-Scan (mask_history=False) bzw. dem vollen Scan (mask_history=
  True) statt raw auszuliefern — plus Eviction-Warnlog und Audit-Event
  `staged_shield_miss` (1x je Turn).
- **SIGTERM-Handler entfernt** (teknium Item 3): aus `lifecycle.py` — ein
  Plugin darf das prozessweite Signal-Handling von Hermes nicht ersetzen;
  atexit + `on_session_finalize` decken den Mapper-Flush ab.
- **Profil-Scripts entfernt** (teknium Item 4): `scripts/setup_profiles.py`,
  `setup-profiles.sh`, `enable_all_profiles.py` samt Tests; README/README.de/
  INSTALL.md verweisen auf `hermes -p <profile> plugins enable privacy-shield`.
- **expanduser im Config-Layer** (Smith Blocker-3): `load_config()` liefert
  `storage_path`, `*_restore_dir`, `audit_jsonl_path`, `audit_log_path`
  expandiert — ein literal-`~`-Pfad kann keine CWD-relativen Artefakte mehr
  erzeugen (Root-Cause des Repo-Leak vom 2026-11-11).
- Desktop-Install-Texte (docs/INSTALL.md): kein „pip kopiert nach
  desktop-plugins" mehr — Hermes installiert `desktop/` selbst.
- **Packaging** (link-devops-Findings t_a6a88c66): `config/audit_articles.yaml`
  landet jetzt im Wheel/SDist (package-data); `audit/collector.py` nutzt den
  pkg-root-`config/`-Default statt des nie existierenden `audit/config`-
  Pfads (kein stiller Fallback mehr); .gitignore: `dist/`/`build/`.
- Tests: 1078 passed / 2 skipped; mypy --strict grün; CI-Lint-Liste von
  den entfernten Scripts befreit.

## [1.9.2] - 2026-11-11

### Doctor-Key-Assertion: kein Silent-False-Pass mehr ohne Encryption-Key

- **Regression (1.9.0–1.9.1)**: `privacy-shield doctor --quick` false-passte
  ohne Encryption-Key als „2/2 OK, exit 0" — Stage 1 (Scan) ist ohne Key
  lauffähig und Stage 2 gibt ein ephemeres, nicht persistiertes Testtoken auf
  stdout aus, das die klassischen stdout-Greps füttert. Betraf u. a. einen
  ungepatchten hermes-managed CLI-Snapshot (plugin-sources installs-venv);
  Cron-Pfad war durch den Key-Pre-Check des Wrappers abgedeckt, ein keyloser
  manueller CLI-Lauf nicht.
- **Fix (Pre-Stage 0)**: `cli.py::doctor` assertiert jetzt VOR Stage 1, dass
  `load_config().encryption_key` auflösbar ist; ohne Key → `FAIL — encryption
  key missing`, exit **2**. Exit 1 bleibt reserviert für failed automated
  stages (Stage 4/5 sind manuell und gate den Exit nicht).
- **Wrapper-Vertrag** (`scripts/cron/privacy-shield-doctor.sh`, SoT
  `~/.hermes/scripts/`): Key-Pre-Check exit **4** + Key-Provisionierung via
  `pass` VOR dem CLI-Call; `last_doctor_ok` wird nur bei cli exit 0 gesetzt.
  RC-Capture über `RC=0; OUTPUT=$(cmd) || RC=$?` (kein `if ! cmd` — dort ist
  `$?` der Negations-Status).
- Regression: keyless (`env -i`, scratch HOME) → exit 2; with-key → exit 0
  „2/2 OK"; `tests/test_doctor.py` assertiert Verhalten, keine Snapshots.

### R-1: History-Masking (Option b — Design-Report `03-Projects/Hermes-Plugins/security-suite-hackathon150309/11-R1-History-Masking-Design.md`, Dirk-GO)

- **P2 geschlossen**: `apply_shield_to_request` maskiert jetzt ALLE User-Messages
  des ausgehenden Requests (str + Multimodal `text`/`input_text`-Parts), nicht
  mehr nur den Live-Prompt. Neu: auch OHNE Staged-Slot (Live-Prompt PII-frei
  oder Turn-ID-Mismatch) werden alle User-Messages unabhängig gescannt und
  maskiert — genau das Szenario, in dem R-1 rohe History-PII rausließ.
- **P3 geschlossen (Suite-Pfad)**: neues Flag `mask_sidecar_suffix` (Default on)
  scannt die Bytes HINTER dem Live-Prompt (Memory-Prefetch, Plugin-Kontext)
  statt sie byte-exakt zu erhalten. Unbekannte Wire-Shapes bleiben fail-safe
  (Full-Mask).
- **Per-Message-Memo**: Key `session_id + SHA-256(content)` → Masking-Ergebnis,
  Lifetime = Turn (kein Persistent-Cache, Hard-Cap 256 Einträge): der Core
  baut das Payload pro API-Attempt neu, die Detektor-Kette läuft damit einmal
  pro Turn pro Message statt pro Attempt (Tool-Loop 10–30×). Pro Turn werden
  frische Mapping-Zeilen geschrieben (newest-row-wins + frisches `expires_at`)
  — Restore-Vertrag bleibt intakt.
- **Config-Flags**: `mask_history` (Default **on**, Ollama-Exemption wie
  bisher; Off-Switch für Performance-sensible Deployments) und
  `mask_sidecar_suffix`. `mask_history: false` reproduziert exakt die
  v1.9.1-Semantik (nur Live-Prompt).
- **P4 bleibt offen** (dokumentiert in README): Summary-/Aux-Calls (Iteration-/
  Chat-/Codex-/Anthropic-Summary) bypassen die `llm_request`-Middleware
  strukturell — schließbar nur durch den Upstream-Core-PR (Option c).
- Audit: ein `pseudonymization_applied`-Event pro Turn — jetzt auch für
  Standalone-History-Maskierung ohne Staged-Slot (statt Stillstand).
- Tests: History-Masking-Regressionen (2 User-Messages mit PII, Multimodal,
  Ollama-Exemption, Memo-Idempotenz pro Attempt, Turn-Reset). Drei Bestand-
  Tests, die die alte „kein Staged → Request unverändert"-Semantik kodierten,
  wurden auf die neue Semantik umgestellt (der R-1-Defekt war genau diese
  Semantik).
- Review: Fix-Delta `fba3d4f..191bf70` geprüft von orakel (t_eb5a2461) und
  seraph (t_9c75defc) — beide Verdict PASS; Doctor-Fix-Review seraph
  (t_9e7cd36b) PASS inkl. INFO „Version-Bump ausstehend" (dieser Release).

### Standalone-Key-Contract (Note)

- **Note**: Der 1.9.x-Standalone-CLI-Key wird nicht mehr im Plugin aufgelöst
  (pass/os.environ-Routen entfernt, Hackathon-Review F1). Cron-/Launchd-
  Wrapper provisionieren den Key via pass-Export oder
  `PRIVACY_SHIELD_KEY_FILE`; Muster: deployierter Cleanup-Wrapper.
  In-Repo-Cron-Kopie nach PR-Abschluss synchronisiert.

<!-- previous entries below -->

## [1.9.1] - 2026-11-10

### Review-Welle 1+2 (Orakel/Smith/Seraph, PR #150309): Masking-Layer-Härtung

- **F1 (BLOCKER, PoC reproduziert, orakel t_c0a50b6f)**: llm_request-Middleware
  feuert PRO API-Attempt (retry/tool loop), der Staged-Slot war consume-once —
  ab Attempt 2 ging roher User-Content unmaskiert raus. Slot ist jetzt
  read-only (Lifetime = Turn, gelöscht in `on_session_end`).
- **F2 (HIGH)**: Rewrite ersetzt nur den Live-Prompt-Anteil und erhält den
  Core-Sidecar-Kontext (Firewall/Prefetch/Notes) byte-exakt; unbekannte
  Shapes → Full-Content-Masking (fail-safe).
- **F4**: `secret_scope.get_secret`-Fehler (z.B. UnscopedSecretError unter
  Multiplex) werden wie "Key fehlt" behandelt — Plugin-Load crash nicht.
- **F5**: `PRIVACY_SHIELD_KEY_FILE` verweigert nicht-reguläre Dateien,
  group/other-zugreifbare Keys und fremde Owner (Read-Bits + Owner-Check,
  orakel W2-3).
- **Smith 001 (HIGH)**: leerer `turn_id` ist keine Wildcard mehr —
  Cross-Turn-Contamination geschlossen (exact match, beide-leer = nur
  id-less-Surfaces).
- **F3**: `hook_priority` ist deklarativ-only (Core v0.23 konsumiert es
  nicht) — Manifest-Kommentare + CHANGELOG gestellt.
- Tests: 1069 passed / 2 skipped; Falsifikations-PoC `tests/poc_orakel_f1_f2_falsification.py`.

<!-- previous entries below -->

## [1.9.0] - 2026-11-10

### Hackathon-Review (NousResearch, PR #150309): reine Upstream-Plugin-Route

- **Kein Core-Patching mehr**: `scripts/auto_apply_hook.py` (turn_context
  -Patcher + 6h-Crontab) komplett entfernt; `install.sh` ohne
  Cron-/Config-Steps. Privacy-Shield nutzt nur die Upstream-Contracts.
- **Masking via llm_request-Middleware**: der pseudonymisierte Prompt wird
  von `pre_llm_call` gestaged und von der neuen `llm_request`-Middleware in
  die User-Message des api_kwargs geschrieben (Plugin-Contract statt
  Core-Patch). Lokale Provider (ollama) bleiben ausgespart; das Audit-Event
  `pseudonymization_applied` wird erst beim tatsächlichen Rewrite geloggt.
- **Block-Contract**: Strict-/Paranoid-Vetos nutzen jetzt
  `{"action": "block", "message": ...}` (upstream pre_llm_call-Contract,
  #57364) statt `{"blocked": True}`-Core-Patch-Override. Strict ohne
  Provider-Kontext (upstream übergibt keinen) verzichtet auf das Veto,
  maskiert stattdessen und loggt `strict_block_deferred`.
- **Secrets via secret_scope**: der Encryption-Key wird über
  `agent.secret_scope.get_secret("PRIVACY_SHIELD_KEY")` aufgelöst
  (`requires_env` im Manifest); `pass show`-Subprocess und bare
  `os.environ`-Reads entfernt. `privacy-shield setup` ist key-only — keine
  .env-/config.yaml-/Symlink-/pip-Schritte mehr.
- **Dependency-Bounds**: `<next major>` Upper Bounds in `pyproject.toml`
  und `plugin.yaml`.

<!-- previous entries below -->

### Performance — Regex-Detector Fast-Path für Identity-Normalisierung (PR #21)

- `detectors/regex_detector.py`: Identity-Mapping-Schnellpfad — Text ohne
  Zeichen-Transformationen (`normalize_text_with_map` liefert `spans=None`)
  umgeht die Span-Tracking-Normalisierung; Overlap-Clamping-Semantik bleibt
  erhalten, Offsets werden nicht verschoben.
- Unabhängiges Review (Seraph, R6-seraph-perf-fastpath.md): Verdict APPROVE,
  4 Findings (LOW/MEDIUM/INFO, keine Blocker) — Follow-ups: direkte Tests für
  `normalize_text_with_map`/`reanchor_match_offsets` (F2, MEDIUM).

## [1.8.0] - 2026-10-29

### Fix — Dashboard-Self-Load: Plugin-Root statt Bare-Import (PR #25)

- **Dashboard las fremde Kopie**: Der Bare-Import
  (`from privacy_shield import …`) in `dashboard/plugin_api.py` löste bei
  einem stale `site-packages`-Editable-Finder auf eine veraltete,
  fremde Kopie auf — das Desktop-Dashboard las Konfig und State einer
  anderen Installation statt der eigenen.
- **Self-Load-Fix**: `dashboard/plugin_api.py` lädt den Plugin-Root jetzt
  via `importlib.util.spec_from_file_location` unter dem privaten
  Paketnamen `_privacy_shield_dashboard_own` — garantiert aus dem eigenen
  Verzeichnis (`Path(__file__).resolve().parent.parent`), unabhängig davon,
  welche (veraltete) Kopie im Editable-Pfad liegt. `__version__`,
  Config-, Detector- und Pseudonymizer-Symbole werden aus diesem
  selbst-geladenen Root bezogen.
- **mypy-Overrides** (`pyproject.toml`): die dynamische
  Spec-Load-Struktur des Moduls ist aus `valid-type`/`attr`-Codes
  ausgespart (7 Zeilen `[[tool.mypy.overrides]]`); statische Analyse
  bleibt für den Rest der Codebasis unverändert streng.
## [1.7.6] - 2026-10-29

### Restore-Miss-Platzhalter, Session-Splice-Repair, Kanban-Channel (Dirk-Entscheidungen 2026-10-29)

- **Entscheidung 1 — `restore_miss_strategy` (Default `placeholder`):**
  Unauflösbare Rest-Tokens im erlaubten Restore-Pfad werden durch den
  Platzhalter `[maskiertes PII – nicht wiederherstellbar]` (En-Dash U+2013)
  ersetzt; `keep` belässt das Token wörtlich. Override
  `restore_miss_placeholder` für EN-Deployments (DE default, EN override).
  Ungültige Werte → Default mit WARNING (analog `reasoning.mode`).
  Platzhalter ersetzt ausschließlich den Token-Span — ein am Token klebender
  Suffix (`..._002dem`) bleibt erhalten. Residual-Pass läuft **nur** hinter
  dem Channel-Gate; auf nicht erlaubten Channels wird nichts substituiert.
  Metric: `restore_misses` in `get_metrics()` + Prometheus-Counter
  `privacy_shield_restore_misses_total`. Log: WARNING
  `restore_miss (session=…, type=…, serial=…)` — ohne PII, ohne Klartext.
- **Entscheidung 2 — Session-gebundener Splice-Repair:** Ein vom Modell
  „gesplictes“ Token (Serial korrekt, Hash/Rest kaputt) wird über
  `(type_lower, token_serial)` **innerhalb derselben Session** repariert.
  Eindeutigkeit = **genau ein** unterschiedliches Original unter den
  Kandidaten (Row-Anzahl irrelevant — 4 Rows / 2 Originale → mehrdeutig →
  Platzhalter). Kein Cross-Session-Fallback, leerer `session_id` nie
  reparaturfähig, Legacy-Tokens ohne Serial niemals.
  Performance-Konzept: PBKDF2 (600k Iterations) ≈ 40–120 ms/Row
  (host- und backendabhängig — gemessen ~86 ms mit hashlib, ~117 ms mit
  dem cryptography-Backend) — deshalb
  neue Spalte `token_serial` (Nullable; `NULL` = unmigriert, `-1` =
  verarbeitet ohne Serial) + Index `(session_id, type, token_serial)`;
  `store()` parst den Serial **vor** der Verschlüsselung. Bounded
  Lazy-Backfill: ≤ 200 Rows pro Auflösung, höchstens einmal pro (session,
  type), unter dem bestehenden Lock. Operator-Backfill:
  `scripts/backfill_token_serial.py` (resumable, chunked, mit Fortschritt).
  Beide Backends (SQLite `MappingTable`, `InMemoryMappingTable`) implementieren
  den Repair — das In-Memory-Backend parst den Serial ohne Entschlüsselung.
- **Entscheidung 3 — Channel `kanban`:** `kanban` in
  `_default_restore_channels()` (Variante a, nur der Bare-Eintrag).
  Chat-ID-Allowlist (`allowed_chats` / `allowed_chat_ids` / telegram-send)
  bleibt unverändert die Vertrauensgrenze; `ALLOWED_RESTORE_CHANNELS` in
  `plugin.py` bleibt leer (kein globales Hardcoding); Tool-Egress (write_file,
  terminal, MCP, kanban_attach) bleibt ausdrücklich nicht restore-fähig.
- **FIX-1B erhalten:** `OutputSanitizer.sanitize` behält die
  2-Tuple-Rückgabe `(text, count)`; die frisch erzeugten Tokens werden über
  den optionalen Out-Parameter `fresh_tokens` gemeldet und vom
  Restore-/Splice-/Platzhalter-Pass ausdrücklich nicht angefasst.
- **Security-Hardening (Review-Feedback PR #26, 2026-11-06):**
  - **Finding 3f (HIGH, Merge-Blocker)** — `resolve_fuzzy_token` (SQLite)
    vertraute dem manipulierbaren `token_serial` unverifiziert. Ein Angreifer
    mit DB-Schreibzugriff konnte den Serial einer Row auf einen fremden Wert
    setzen und so ein falsches Original restorieren (Cross-Session-Mis-Repair).
    Fix: Serial-Verifikation im Restore-Pfad — der Serial jeder
    Kandidaten-Row wird aus deren eigenem Token neu abgeleitet; Mismatch →
    Row fliegt aus der Kandidatenmenge **und** wird auf den abgeleiteten
    Serial zurückgesetzt (Angriffszustand bereinigt). PII-frei geloggt als
    `token_serial integrity violation` (WARNING). Regression:
    `TestLegacyRowsSqlite::test_attacker_manipulated_serial_fails_closed_and_repairs`.
  - **Review F4 (MINOR)** — Kandidaten-Query füllt das LIMIT (`max_rows`) →
    Eindeutigkeit jenseits des Fensters unbeweisbar → fail-closed
    (Platzhalter). Regression: `test_candidate_window_truncation_fail_closed`.
  - **Review F5 (MINOR)** — nicht-String `restore_miss_placeholder` aus YAML
    überlebt den Config-Merge nicht mehr: `isinstance(str)`-Prüfung in
    `load_config` (Fallback + WARNING) und `validate_config` (Issue).
  - **Finding 7g (LOW)** — Residual-Pass-Summary: `WARNING` bei `misses > 0`
    (Security-Monitoring), `INFO` bei reinen Repairs.
  - **Review F7 (LOW)** — `InMemoryMappingTable.resolve_fuzzy_token` iteriert
    jetzt eine Snapshot-Kopie der Session-Entries unter dem Lock statt des
    Live-Dicts (Race mit concurrent `store()`).
  - `restore_miss` war bereits auf `WARNING` geloggt (Finding 7d: Review-PoC
    lief gegen die installierte Kopie, nicht gegen den Branch-Source — im
    Branch-Code belegt: `plugin.py::_resolve_residual_tokens`).

## [1.7.5] - 2026-10-25

### Fix — Token-Pattern-Lookbehind entfernt (PS-MASK-006, MEDIUM)

- **PS-MASK-006** (MEDIUM): Der negative Lookbehind `(?<![A-Za-z0-9])` in
  `_compile_token_pattern` (mapping_table.py) brach die Token-Erkennung,
  wenn ein Token ohne Delimiter direkt auf Alphanumerik folgte
  (Compound-String `abcTOKEN_PHONE_a1b2c3d4e5_001`). Der Lookbehind ist
  entfernt: Der Token-Prefix (`TOKEN_`/`PS_`) ist im Output-Stream
  global eindeutig, Prefix + TYPE + Hash genügen zur Disambiguierung. Ohne
  Fix verpasste `_mask_tokens` (output_sanitizer) das Token, der Detektor
  matchte den Token-Hash als hex-PII (cookie_id/gps) → Re-Tokenisierung,
  Output korrupt, Restore gebrochen.
- Regressionstests: Pattern-Level (`test_ps_mask_006_token_preceded_by_
  alphanumerics_no_delimiter`) und End-to-End über `_mask_tokens` →
  `detector.scan` mit Compound-String-Payload
  (`test_ps_mask_006_compound_string_token_is_masked_before_detector_scan`).
- Suite: 1051 passed, 1 skipped, 0 failed (Hermes-Venv-Python); mypy --strict
  (mapping_table.py + output_sanitizer.py) clean.

Korrektur zur 1.7.4-Überschrift: Dort stand fälschlich "11 geschlossen" —
tatsächlich wurden in 1.7.4 **10** der 11 MEDIUM/LOW-Findings geschlossen;
das elfte (PS-MASK-006) folgt erst mit diesem 1.7.5-Release.

## [1.7.4] - 2026-10-23

Security-Hardening-Release: Audit-Follow-up-Gate aus PR #17-Audit.

### Audit-Follow-up-Gate — 10 MEDIUM/LOW-Findings aus PR #17-Audit geschlossen (PR #19, #20, #22, #23, getsequenziell gemerged)

- **PS-EMAIL-003** (PR #19): Header-Injection via preserved CR — bare CR → Space,
  C0/C1-Steuerezeichen entfernt, Header-Namen am Trust Boundary gegen
  rfc5322 field-name validiert, Echo-Zeile steuerzeichenfrei.
- **PS-EMAIL-005** (PR #19): LookupError-Crash via Angreifer-charset —
  `_safe_charset` (Regex + `codecs.lookup`), Fallback utf-8, Decode-Backstop.
- **PS-EMAIL-006** (PR #19): MIME-Resource-Exhaustion — Struktur-Limits,
  iterativer Walk, `max_mime_depth=20` / `max_mime_parts=300`.
- **PS-EMAIL-007** (PR #19): broken `_drop_depth` — Tag-Stack mit
  matching-pop accounting, Subtree-Suppression endet am korrekten Tag.
- **PS-REST-003 / PS-TOCTOU-008** (PR #22): Symlink-Races — fd-basierte
  `ensure_secure_dir` (`O_NOFOLLOW|O_DIRECTORY` + fstat + fchmod,
  `fs_hardening.py`), `render_allowed` fail-closed im Restore-Pfad.
- **PS-CHANNEL-007** (PR #23): `cron` aus `_default_restore_channels`
  entfernt — Restore in cron nur noch per explizitem Operator-Opt-in.
- **PS-MAPPER-004** (PR #23): `_build_mapper` fail-closed bei enabled +
  storage_mode=disk + fehlendem `encryption_key` (`RuntimeError`); disabled
  bewahrt die Phase-4-Graceful-Disable-Semantik.
- **PS-PIPE-001** (PR #20): Content-first Attachment-Routing (`is_supported`)
  — gefälschte MIME-Metadaten können kein Attachment mehr allein routen;
  MIME-only-Claims nur als Fallback.
- **PS-INPUT-009** (PR #20): Non-string MIME-Typen/Pfade → explizite
  Fehlerzeile statt AttributeError/TypeError aus dem pre_llm_call-Hook.
- Merge-Reihenfolge: #19 → #22 → #23 → #20; finale Kombinat-Suite
  (1044 passed, 6 skipped); Deploy-Kopie (plugins-Symlink) auf neuen
  main-Stand verifiziert.

## [1.7.3] - 2026-10-22

### Security + Fix — Email-Attachment-Preprocessor P1, Offset-Drift-Fix (t_025240da)

- **Lücke geschlossen:** `.eml`-Attachments erreichten das Modell unsanitisiert
  (Tracking-Pixel, Click-Tracker-Links, sensible Mail-Header
  `X-Originating-IP`/`X-Mailer`/`Received`). Neuer `EmailPreprocessor` in
  `preprocessors/email.py` schließt an die einheitliche Attachment-Schleife
  (PDF, Bild) an; sanitisierter Text nach `email_restore_dir` (Default
  `~/.hermes/privacy/restore/email`). Settings: `email_enabled` (true),
  `email_restore_dir`, `email_max_size_mb` (10), `email_pixel_max_dim` (2),
  `email_rewrite_links_to_blank` (true). Fehlgeschlagene Extraction dropt das
  Attachment mit `eml_summary` (ohne PII).
- **Offset-Drift geschlossen (Root Cause unrestorer Tokens):**
  `normalize_text` ist nicht längenerhaltend (html.unescape, %-Decoding,
  Whitespace-Collapse, `[at]`/`[dot]`-Rewrites) — Matches im normalisierten
  Raum trugen falsche Offsets für den RAW-Prompt. Neu:
  `normalize_text_with_map` führt für jedes Output-Zeichen das
  `(orig_start, orig_end)`-Span mit, auf dem re-anchored wird
  (`_assert_map_matches` als Invariante).
- **Name-Detector FP-Guards:** zusätzliche deutsche Stop-Wörter (Bestätige,
  Bestätigung, Empfang, Erhalt, Kontakt, Telefon, Telefonnummer, Mobil,
  Nutzer, Benutzer, Kunde, Kunden).
- **`confidence_threshold` bleibt 0.8** (REVERT der 0.65-Experiment-
  Änderung): Übermaskierung von Profil-/Agentennamen + frisch gemintete,
  unrestorer Tokens → Restore-Misses flottenweit. Das ursprüngliche
  Problem (Namen in E-Mails) löst die Whitelist + der Email-Preprocessor,
  nicht der globale Threshold.
- OCR-Repair für E-Mail-ähnlichen Text im Image-Preprocessor
  (`_repair_ocr_email`).

## [1.7.2] - 2026-10-06

### Fix — Token-Restore: Whitelist nie leer + cron-Platform

- **Lücke geschlossen:** `_default_restore_channels()` lieferte `()` wenn pass/env
  keine Chat-ID fand. Profile ohne explizites
  `plugins.entries.privacy-shield.restore_allowed_channels` skippten jeden Restore
  → User sahen `TOKEN_*` statt Klartext.
- **Default-Whitelist** enthält jetzt immer bare Platforms:
  `telegram`, `desktop`, `cli`, `cron` (optional plus `telegram:<chat_id>`).
- **`platform="cron"`** whitelisted: Scheduler stampft `cron`, Delivery geht an den
  User — ohne Eintrag blieben Cron-Antworten tokenisiert.
- Restore-Logs: channel + session-prefix; WARNING wenn nach erlaubtem Restore
  noch `TOKEN_*` übrig (Mapping-Miss / korrupter Token), ohne PII.
- Tests: `test_restoration_runs_for_cron_platform`,
  `test_default_restore_channels_never_empty`.
- Nebenbei: auto-apply-Hook-Anker an Hermes v0.21.5
  (`_collect_pre_llm_call_context`) angepasst.

## [1.7.1] - 2026-09-21

### Security — Reasoning-Schutz: Drei-Quellen-Fallback (provider_data / model_extra)

- **Lücke geschlossen (GB-009-Re-Open):** `NormalizedResponse.reasoning_content` und
  `reasoning_details` sind read-only Properties über `provider_data`. v1.7.0 scheiterte
  am `setattr` (fail-open) und verwarf das Token — unredigiertes Reasoning landete in
  `state.db`. v1.7.1 mutiert `provider_data` direkt als Fallback; Core liest über die
  Property aus genau diesem Dict, die Redaktion persistiert.
- **Lücke geschlossen (Seraph F1):** SDK-Varianten, die `reasoning_content` NUR in
  `model_extra` ablegen, werden jetzt ebenfalls redigiert.
- **Smith C-001:** `provider_data=None` wird vor der Fallback-Mutation zu `{}` initialisiert.
- **Smith M-002:** Neue Audit-Events `reasoning_redaction_fallback` und
  `reasoning_redaction_bypass` — Fail-Open-Pfade sind strukturiert sichtbar,
  Silent-Failure-Charakter endet.
- Neue Tests: 8 (provider_data-Fallback, provider_data=None-Init, model_extra-Quelle,
  Anthropic-Style reasoning_details, Tuple-Skip, No-Regression, Audit-Event, codex-Untouched).
  Full-Suite: 926 passed.

# Changelog

## [1.7.0] - 2026-09-09

### Security — Reasoning-Schutz v2 (Pre-Intake-Redaktion)

- **GB-009 geschlossen (plugin-only):** Neuer `post_api_request`-Hook
  redigiert Reasoning-Felder (`reasoning`, `reasoning_content`,
  `reasoning_details`) in-place auf dem Live-`assistant_message`-Objekt
  **bevor** Hermes-Core `_persist_session` läuft. `state.db` erhält
  nur noch tokenisierte Reasoning-Texte — die v1.6.1
  Persistenz-Limitation entfällt.
- Mechanismus: Hook feuert direkt nach Response-Intake
  (`agent/turn_response_intake.py`), vor `build_assistant_message`
  und vor dem Tool-Loop; die Mutation schlägt auf Persist-Row,
  Replay und `result["last_reasoning"]` durch.
- `post_llm_call`-In-Memory-Redaktion (v1.6.1) bleibt als
  Defense-in-Depth aktiv (deckt conversation_history-Nachzügler ab).
- Fail-open: Setattr-/Attribut-Fehler am SDK-Objekt werden geloggt,
  blockieren den Turn nie.
- Audit-Event `reasoning_redaction_applied` mit
  `source=reasoning_block_pre_intake`.

### Fixed
- `transform_llm_output` erhielt seit Hermes-Core-Umbau kein
  `target_channel` mehr → Restore fiel für alle Channels durch
  (Fallback auf `platform`).
- PDF/Image-Preprocessor-Import unter Loader-Namespace
  (`hermes_plugins.<slug>`) repariert — Attachments werden wieder
  gescannt.
- Relative Imports in `audit/collector.py`/`exporter.py` (eine
  Mapping-Table pro Prozess statt zwei).

---

## [1.6.6] - 2026-08-28

### Security
- Secure-restore fallback docs clarified: `/tmp` is never used as
  fallback (world-readable on multi-user hosts); fallback is always the
  hermes-private `~/.hermes/privacy/restore` tree, chmod 0o700
- Runtime audit data (previously tracked under a literal `~/` path
  artifact) removed from the repo; `~/` added to .gitignore

### Changed
- Docs (INSTALL, USER-GUIDE, CHANGELOG) updated to reflect the
  `~/.hermes/privacy/restore` default instead of `/tmp` paths

---

## [1.6.5] - 2026-08-23

### Changed
- Version bump to 1.6.5 (release PR #7)

---

## [1.6.3] - 2026-08-23

### Changed
- Plugin description shortened and neutralized for Desktop-App display

---

## [1.6.3] - 2026-08-23

### Changed
- Plugin-Beschreibung gekürzt und neutralisiert für Desktop-App-Anzeige

---

## [1.6.2] - 2026-08-23

### Changed
- Removed private references from code comments and test fixtures (sanitization)

### Security
- Public repository surfaces are now free of personal references

---

## [1.6.2] - 2026-08-23

### Changed
- Private Bezüge aus Code-Kommentaren und Test-Fixtures entfernt (Sanitisierung)

### Security
- Öffentliche Repository-Oberflächen sind jetzt frei von persönlichen Bezügen

---

## [1.6.1] - 2026-08-23

### Added
- **Reasoning-In-Memory tokenization** via `post_llm_call` hook. Mutates
  `reasoning` / `reasoning_content` fields in assistant messages in-place
  in the `conversation_history` array; the mutation propagates to the
  original `messages` array (Spike-001 proof).
- **New config class** `ReasoningBlockConfig` in `config.py` with
  `mode` (off/audit/restore, default restore), `confidence_threshold`
  (default 0.85) and `skip_fields` (default `["codex_reasoning_items"]`).
- **14 new tests** in `tests/test_reasoning_block_protection.py`:
  5 paraphrased Stolen-Thoughts examples (API key, email, name +
  context, postal address, login path + token), spike proof
  (mutation propagates), mode tests, latency test (<50 ms),
  audit-log test, runtime-guard tests.
- **28 red-team tests** in `tests/test_red_team_seal_team_bypass.py` —
  Unicode/encoding token-bypass attempts against v1.6.1, all green.
- **GB-010 fix** in `plugin.py` + `token_validator.py` — defensive
  check for `last_reasoning` residual PII after redaction.
- **Dashboard API** `dashboard/plugin_api.py` with endpoints
  `GET /api/plugins/privacy-shield/reasoning` and
  `POST /api/plugins/privacy-shield/reasoning` for desktop controls.
- **Audit-log entry** `source=reasoning_block` with persistence
  limitation note.
- **Documentation**: README "Reasoning Protection (In-Memory)" section,
  new `docs/reasoning-protection.md` with limitation note.

### Changed
- `post_llm_call` now accepts `conversation_history` from `kwargs` and
  calls `_redact_reasoning_in_history`.
- `__version__` → `1.6.1`; `plugin.yaml` → `version: "1.6.1"`.

### Constraints
- No Hermes core patch — everything stays plugin-only.
- `state.db` may contain unmutated reasoning PII briefly before hook
  invocation; this limitation is explicitly documented in
  `docs/reasoning-protection.md`.

---

### Added
- **Reasoning-In-Memory-Tokenisierung** via `post_llm_call`-Hook. Mutiert
  `reasoning` / `reasoning_content` in Assistant-Nachrichten in-place
  im `conversation_history`-Array; die Mutation wirkt auf das Original-
  `messages`-Array durch (Spike-001-Beweis).
- **Neue Config-Klasse** `ReasoningBlockConfig` in `config.py` mit
  `mode` (off/audit/restore, default restore), `confidence_threshold`
  (default 0.85) und `skip_fields` (default `["codex_reasoning_items"]`).
- **14 neue Tests** in `tests/test_reasoning_block_protection.py`:
  5 paraphrasierte Stolen-Thoughts-Beispiele (API-Key, E-Mail, Name +
  Kontext, Postanschrift, Login-Pfad + Token), Spike-Beweis
  (Mutation schlägt durch), Modus-Tests, Latenz-Test (<50 ms),
  Audit-Log-Test, Runtime-Guard-Tests.
- **28 Red-Team-Tests** in `tests/test_red_team_seal_team_bypass.py` —
  Unicode/Encoding-Token-Bypass-Versuche gegen v1.6.1, alle grün.
- **GB-010-Fix** in `plugin.py` + `token_validator.py` — defensiver
  Check auf `last_reasoning` Rest-PII nach Redaktion.
- **Dashboard-API** `dashboard/plugin_api.py` mit Endpunkten
  `GET /api/plugins/privacy-shield/reasoning` und
  `POST /api/plugins/privacy-shield/reasoning` für Desktop-Controls.
- **Audit-Log-Eintrag** `source=reasoning_block` mit Persistenz-
  Limitation-Hinweis.
- **Dokumentation**: README-Abschnitt "Reasoning-Schutz (In-Memory)",
  neue `docs/reasoning-protection.md` mit Limitation-Hinweis.

### Changed
- `post_llm_call` nimmt jetzt `conversation_history` aus `kwargs` entgegen
  und ruft `_redact_reasoning_in_history` auf.
- `__version__` → `1.6.1`; `plugin.yaml` → `version: "1.6.1"`.

### Constraints
- Kein Hermes-Core-Patch — alles bleibt Plugin-only.
- `state.db` kann Reasoning-PII kurzzeitig vor Hook-Feuerung enthalten;
  diese Limitation ist in `docs/reasoning-protection.md` explizit
  dokumentiert.

## [1.5.0] - 2026-08-23 (DESKTOP-CONTROLS: official backend + desktop plugin)

### Added
- **Desktop-Controls backend** (`dashboard/plugin_api.py`) — FastAPI router
  mounted at `/api/plugins/privacy-shield/` with:
  - `GET /config` — editable field schema + effective values
  - `POST /config` — validate and persist overrides to `~/.hermes/config.yaml`
  - `GET /status` — version, enabled state, mode, last audit time
  - `POST /restore-test` — synthetic PII pseudonymize/restore smoke test
- **Bundled desktop plugin** (`desktop-plugin/plugin.js`) — single-file ESM UI
  pane using `@hermes/plugin-sdk` components and theme variables.
- **Config persistence** — `config.load_config()` now reads user overrides from
  `plugins.entries.privacy-shield` in `~/.hermes/config.yaml` so UI edits take
  effect after plugin reload.
- **Install hook** (`setup.py`) — copies `desktop-plugin/` into
  `~/.hermes/desktop-plugins/privacy-shield-controls/` on `pip install` and
  `pip install -e .`.
- **Tests** — `tests/test_dashboard_api.py` (backend endpoints) and a frontend
  file-sanity check.
- **Documentation** — `docs/desktop-controls.md` and README section.

### Changed
- `__version__` → `1.5.0`; `plugin.yaml` → `version: "1.5.0"`.
- `pyproject.toml` + `MANIFEST.in` include `dashboard/` and `desktop-plugin/`
  files in the wheel.

### Verification
- 756 tests green across Python 3.10 / 3.11 / 3.12.
- CI: `lint`, `type`, `security`, `test` all green on PR #1.

## [1.4.1] - 2026-08-23 (BUILD-OWASP-ATLAS: OWASP LLM Top-10 + MITRE ATLAS Mapping)

### Added
- **OWASP LLM Top-10 (2025) + MITRE ATLAS Mapping** (`audit/owasp_atlas_mapping.py`).
  Jeder Audit-Event-Typ wird automatisch mit `owasp_risk` (z.B. `LLM02`) und
  `atlas_technique` (z.B. `AML.T0024`) getaggt.
- **`AuditEvent.owasp_risk` + `atlas_technique`** — Neue Felder in
  `audit/report_data.py`; CSV/JSON/PDF-Export zeigen die Codes.
- **Auto-Mapping im AuditLogger** — `AuditLogger.log()` fügt automatisch die
  korrekten OWASP/ATLAS-Codes basierend auf `event` hinzu.
- **`docs/OWASP-LLM-TOP10-MAPPING.md`** — Compliance-Referenz mit
  Abdeckungsübersicht vs. Mitbewerber (Lakera, Noma, Zenity).
- **30 neue Tests** (`tests/test_owasp_atlas_mapping.py`) — Mapping-Korrektheit,
  Enrichment, Coverage-Summary, Fallback-Verhalten.

### Changed
- `__version__` → `1.4.1`.
- CSV-Export: Spalten `owasp_risk` + `atlas_technique` in der `audit_events`-Section.
- PDF-Export: Event-Tabelle zeigt jetzt `OWASP` und `ATLAS` Spalten.

### Verification
- 748 Tests grün (711 v1.4.0-Baseline + 30 neue Mapping-Tests + 7 Regressionen).
- Bandit: 0 HIGH/MEDIUM.
- ruff: clean (Injection-Shield), Privacy-Shield hat bestehende
  Pre-existing-Lint (collector.py F401, pdf_renderer.py PIE810 — nicht von
  dieser Änderung eingeführt).

## [1.4.0] - 2026-08-23 (BUILD-PS-AUDIT-PDF: Audit-Trail PDF-Export)

### Added
- **Audit-Trail PDF-Export** (`privacy_shield.audit`) — Plugin-only (ADR-007).
  `privacy-shield audit-export` generiert DSGVO/EU-AI-Act-konforme Reports aus
  dem JSONL-Audit-Log. Unterstützt PDF, CSV und JSON.
- **Ed25519-Signatur** (`audit/signer.py`) — Jeder Export kann mit einem
  privaten Schlüssel signiert werden; die Signatur ist mit dem Public Key
  verifizierbar. Für PDF/CSV/JSON wird eine detached `.sig`-Datei geschrieben.
- **`AuditExporter` Python-API** (`audit/exporter.py`) —
  `AuditExporter(config=..., mapper=...).export(...)` mit `sign=True` und
  `format="pdf|csv|json"`.
- **Audit-Sub-Paket** (`audit/`) — Struktur: `__init__.py`, `collector.py`,
  `pdf_renderer.py`, `csv_renderer.py`, `exporter.py`, `signer.py`,
  `report_data.py`. Legacy-Import `from privacy_shield.audit import AuditLogger`
  bleibt funktional.
- **Compliance-Article-Mapping** für DSGVO Art. 25, 32, 35 und EU AI Act
  Art. 9, 11, 12, 14 in `config/audit_articles.yaml`.
- **Demo-PDF** `examples/audit-report-sample.pdf` als Workshop-Material.
- **137 Audit-Tests** — PDF-Rendering, CSV/JSON, Signer, Exporter, CLI,
  Paket-API, Audit-Log-Persistence.

### Changed
- `__version__` → `1.4.0`; `plugin.yaml` → `version: "1.4.0"`.
- `pyproject.toml` liest die Version dynamisch aus
  `privacy_shield.__version__` (`[tool.setuptools.dynamic]`).
- `scripts/sync_version.py` unterstützt jetzt dynamische pyproject-Versionen.
- `README.md` um ausführliche Audit-Export-Section erweitert.

### Verification
- 711 Tests grün (589 v1.3.2-Baseline + 122 neue Audit/Export-Tests).
- py_compile-Smoke-Test für alle `.py`-Dateien erfolgreich.
- Bandit: 0 HIGH/MEDIUM-Findings im Produktions-Code (nur Test-Dateien
  enthalten bekannte LOW/MEDIUM-Patterns wie `exec`/`0.0.0.0`/tempfile).

## [1.3.2] - 2026-08-22 (REPO-SPLIT-PS: Standalone-Repository)

### Added
- **Eigenständiges Repository `MOTHR/hermes-privacy-shield`** — Privacy-Shield
  wurde aus dem Hermes-Monorepo (`dsgvo-privacy-shield`) ausgegliedert und
  ist jetzt ein unabhängiges, versioniertes Python-Package.
- `README.md` und `docs/INSTALL.md` verweisen jetzt auf das neue Repository
  inklusive `pip install git+ssh://git@github.com:MOTHR/hermes-privacy-shield.git@v1.3.2`.

### Changed
- Keine funktionalen Code-Änderungen gegenüber dem letzten
  Hermes-Stand; die Ausgliederung ist ein reines Repository-Move.

### Migration
- Bisherige Remote `MOTHR/dsgvo-privacy-shield` bleibt als Archiv erhalten.
- Neuinstallation/Update erfolgt ab sofort aus `MOTHR/hermes-privacy-shield`.
- Live-Plugin-Pfad `~/.hermes/plugins/privacy-shield` bleibt bis zur
  finalen Umstellung auf das neue Package intakt.

## [1.3.2] - 2026-08-22 (FIX-XPLUGIN-TOKEN: Cross-Plugin Token-Format Kontrakt)

### Added
- **Single-Source-of-Truth Token-Format-Constants in `__init__.py`** —
  `DEFAULT_HASH_LENGTH`, `COUNTER_DIGITS`, `TOKEN_FORMAT_REGEX` und
  `TOKEN_FORMAT_PATTERN` sind jetzt exportiert aus
  `privacy_shield.__init__`. Andere Plugins (insbesondere
  `injection-shield`) koennen diese Konstanten importieren, ohne den
  schweren Detection-Pipeline (`regex_detector` → `presidio` etc.)
  mitzuladen. Schliesslich **ARCH-IS-001 / BUTLER-PS-Cross-Plugin**
  sowie die Luecke in BUTLER-PS (Audit-Log-Korrelation zwischen
  Plugins), die beim Fork von `injection-shield` zu Privacy-Shield
  entstanden ist.

- **`tests/test_xplugin_token_contract.py`** (in injection-shield) — 8
  neue Cross-Plugin-Tests, die **echte** Privacy-Shield-Tokens (per
  `Pseudonymizer._make_token`) durch den Injection-Shield-Detector
  jagen. Vor diesem Patch hat das IS-Test-Set ausschliesslich mit
  handgeschriebenen 8-hex / 4-digit-Fake-Tokens getestet — die echten
  PS v1.3.0-Tokens (10-hex / 3-digit) wurden nie im selben Suite
  verifiziert. Test-Cases:
    1. `test_privacy_shield_exposes_canonical_token_regex` —
       verifiziert dass `privacy_shield.TOKEN_FORMAT_PATTERN` als
       Modul-Export existiert.
    2. `test_injection_shield_pattern_uses_same_canonical_shape` —
       IS-Whitelist matcht die reale PS-Token-Form.
    3. `test_real_ps_tokens_have_v13_shape` — Sanity-Check: PS
       emittiert 10-hex + 3-digit (kein Drift nach Downgrade).
    4. `test_injection_shield_recognises_real_ps_tokens` — Mask-Test
       fuer jeden echten PS-Token aus 4 PII-Typen.
    5. `test_real_ps_tokens_produce_no_injection_hits` — Reine
       PS-Tokens + benigner Wrapper ergeben 0 Hits, 0 User-Actions.
    6. `test_real_injection_next_to_real_token_is_still_detected` —
       Echte Injection neben Token wird weiterhin erkannt (kein
       ueber-maskieren).
    7. `test_legacy_8_4_token_shape_still_tolerated` — Pre-v1.2
       (8-hex / 4-digit) Tokens werden weiterhin whitelisted
       (Rolling-Restart-Schutz).
    8. `test_pre_llm_call_with_real_ps_token_is_clean` —
       End-to-end-Pre-LLM-Call-Scan mit echten Tokens.

### Changed
- **`pseudonymizer.py`** referenziert jetzt die kanonischen Konstanten
  via `from . import DEFAULT_HASH_LENGTH, COUNTER_DIGITS`. Class-level
  `HASH_LENGTH` und `COUNTER_DIGITS` bleiben als Class-Attribute
  erhalten (Backward-Compat fuer externe Aufrufer), werden aber aus dem
  zentralen Modul-Wert abgeleitet.
- **`config.py`** importiert `DEFAULT_HASH_LENGTH` aus `privacy_shield`
  statt es lokal zu definieren. Verhindert Drift zwischen dem
  Konfigurations-Regex (`TOKEN_SUFFIX_PATTERN`) und der tatsaechlichen
  Token-Form.

### Verification
- Privacy-Shield: 548/548 Tests gruen (vorher 493 — die +55 stammen aus
  den letzten PS-Releases, sind orthogonal zu diesem Patch).
- Injection-Shield: 254/254 Tests gruen (vorher 208 — +46 enthalten die
  8 neuen Cross-Plugin-Tests aus diesem Patch).
- Manuelle End-to-End-Verifikation: `Pseudonymizer` emittiert
  `TOKEN_EMAIL_4f2d999ca0_000`, `TOKEN_PHONE_967048f69f_001`, etc.
  (10-hex + 3-digit), `InjectionPatternDetector._mask_tokens()`
  extrahiert sie sauber, `detector.check()` produziert 0 Hits.

## [1.3.1] - 2026-08-22 (FIX-PS3: persistenter Audit-Trail)

### Added
- **Privacy-Shield Audit-Logger (`privacy_shield/audit.py`)** — append-only
  JSONL-Audit-Trail, schreibt pro `pre_llm_call`-Maskierung und
  `post_llm_call`-PII-Detection ein Event.  Side-channel-safe:
  bucketed count (`1-1` / `1-10` / `1-100` / `1-1000` / `10000+`),
  SHA-256-prefixed `session_id_hash` (16 hex, kein Klartext), max 3
  type-samples.  chmod 600 auf der Datei, chmod 700 auf dem Verzeichnis,
  opportunistische Rotation bei > 10 000 Events, fail-soft contract
  (kein raise, PII-Schutz läuft weiter wenn Disk-Write fehlschlägt).
- **Config-Felder** `audit_jsonl_path` (default
  `~/.hermes/profiles/default/workspace/privacy-shield-audit.jsonl`) und
  `audit_jsonl_enabled` (default `True`).  Plugin-YAML exponiert beide
  Felder als Operator-Settings.
- **`tests/test_audit_log_persistence.py`** — 15 neue Tests: file
  creation, chmod 600/700, JSONL round-trip, session hashing, bucketed
  count, type-sample capping, fail-soft contract, plugin integration
  (pre_llm_call emit bei Maskierung, post_llm_call emit bei PII,
  paranoid-mode persistiert vor raise), FIFO-rotation.

### Fixed
- BUTLER-PS-2 HIGH (DSGVO Art. 5(1)(e)): persistenter Audit-Trail war
  seit v1.0.0 im Config-Block auskommentiert — User wiegen sich in
  falscher Sicherheit, 4 Review-Runden haben das nie geprüft.  Re-
  aktiviert mit Side-channel-Disziplin (kein Klartext-PII, kein roher
  Session-String, bucketed Counts).

## [1.3.0] - 2026-08-22 (Phase 2: Image-OCR Pipeline — P0 Hermes)

### Added
- **Phase 2 image OCR** — Privacy-Shield can now process image attachments
  (JPEG, PNG, WebP, HEIC, HEIF, TIFF, BMP) end-to-end.  Tesseract 5.5.2 runs
  locally (no cloud egress, no DSGVO concerns) and feeds the extracted text
  through the existing RegexPIIDetector + Pseudonymizer pipeline.  A
  sanitized image (original + token-only underlay) is rendered to
  `config.image_restore_dir` (default `~/.hermes/privacy/restore/image`,
  chmod 700) so the user gets a visual round-trip artifact.
- `preprocessors/image.py` — new module: `ImagePreprocessor`,
  `OCRResult`, `OCRWord` dataclasses.  HEIC support is opt-in via
  `pillow-heif` and degrades gracefully when the package is missing.
- `scripts/generate_test_image.py` — generates a 1200x900 PNG fixture with
  PII for tests + demos.
- `tests/test_image_preprocessor.py` — 13 tests covering supported formats,
  OCR confidence filter, line-break preservation, error paths (missing /
  unsupported / malformed images), lang override, sanitized image render
  (chmod 700, empty text, long-line truncation).
- Config: `image_enabled`, `image_restore_dir`, `image_max_size_mb`,
  `ocr_lang`, `ocr_min_confidence`.  Plugin YAML exposes all five.

### Changed
- `plugin.py:pre_llm_call()` now invokes `_maybe_process_image_attachments`
  immediately after the PDF pass, so the prompt handed to the detector
  already contains sanitized image content.
- `__version__` → 1.3.0; `pyproject.toml` version and dependency list
  updated accordingly.
- `plugin.yaml` declares `pytesseract`, `Pillow`, `pillow-heif` as
  dependencies.

### Security
- All `pytesseract` / `Pillow` exceptions are caught and re-raised as
  `ValueError` so a malformed image cannot crash the LLM call.
- Restore directory is enforced to mode 0o700 every time it is created
  (re-`chmod` even if it already existed with looser perms).
- OCR confidence per word is honoured: words below `ocr_min_confidence`
  (default 30) are dropped before the detector sees the text.  Tesseract's
  own "-1" sentinel for non-text blocks is filtered by the same threshold.
- DoS guard: `image_max_size_mb` (default 50 MB).  Oversize images are
  logged, not blocked — the real cap lives at the upload layer.

### Tests
- 13 new image-preprocessor tests, all green.
- Full suite: 369 passed (356 Phase-1 baseline + 13 new).  Zero regressions.

### Not in this release
- In-place text replacement on the sanitized image (Phase 2.5) — today the
  token-only text is rendered as a 120-px underlay.
- EXIF metadata stripping before sanitization (Phase 2.5).
- OCR for scanned PDFs (Phase 2.5 — text-PDFs already handled by Phase 1).
- Office formats DOCX/XLSX/PPTX (Phase 3).
- Audio transcription (Phase 4).

## [1.2.1] - 2026-08-21 (Memory-Bounded Salts + clear_cache Hardening)

### Security
- **FIX-3B-v2 HIGH-001** — `_session_salts` was unbounded: every new session
  added a 16-byte salt with no eviction policy. Long-running services that see
  many short-lived sessions could leak memory indefinitely.
  → `_session_salts` and `_session_counters` are now `OrderedDict` with LRU
  eviction at `max_session_salts` (default 1000, ~16 KB salt budget).
- **FIX-3B-v2 HIGH-002** — `clear_cache()` only cleared `_token_cache`, leaving
  per-session salts and counters in memory.
  → `clear_cache()` now drops all three internal caches (token cache, salts,
  counters) for a true hard reset.

### Changed
- `Pseudonymizer.__init__` gains `max_session_salts: int | None = None`.
- `Pseudonymizer.DEFAULT_MAX_SESSION_SALTS = 1_000`.
- LRU eviction of a session drops its tokens from `_token_cache` to keep
  cross-cache consistency (no orphan tokens for a forgotten session).
- `close_session()` refactored to share the new `_evict_session_tokens()`
  helper (DRY: same code path for LRU eviction, `clear_cache`, and
  `close_session`).
- `_make_token` cache-hit path also promotes the owning session to MRU in
  both the salts and counters dicts, so an actively reused session is not
  evicted as LRU.
- `PrivacyShieldConfig.max_session_salts: int = 1_000`.
- `plugin.yaml` settings: `max_session_salts` (int, default 1000).

### Tests
- 5 new regression tests in `tests/test_pseudonymizer.py`:
  `test_max_session_salts_minimum_one`, `test_session_salts_bounded_lru`,
  `test_lru_session_eviction_drops_tokens`, `test_lru_session_access_promotes_to_mru`,
  `test_clear_cache_also_clears_session_salts`.
- Suite: 305 passed (300 baseline + 5 new).

## [1.2.0] - 2026-08-21 (Birthday-Collision Fix)

### ⚠️ Breaking Changes

**Token-Format erneut geändert:** Alte Tokens ohne 3-stelligen Session-Counter (`TOKEN_EMAIL_<10-HEX>`, z.B. aus 1.1.0) sind NICHT mehr mit der neuen Form `TOKEN_EMAIL_<10-HEX>_<COUNTER>` kompatibel.

**Migration für Upgrades von 1.1.0:**
1. `privacy-shield status` zeigt aktive Sessions an.
2. `privacy-shield map --close-all` führt zum Crypto-Shredding alter Mappings.
3. Plugin-Reload: `hermes plugins reload privacy-shield`.
4. Alte `mapping.db` wird NICHT mehr restored. Löschen: `rm ~/.hermes/privacy/mapping.db`

**In-Flight Sessions:** Sessions, die vor dem Upgrade liefen, müssen neu gestartet werden. Alte Tokens werden nicht mehr restored.

### Security
- **Birthday-Collision-Schutz durch Session-Counter:** Jeder neu erzeugte Token in einer Session erhält einen eindeutigen, monoton steigenden 3-stelligen Counter-Suffix (`_000` bis `_999`). Damit sind Hash-Kollisionen innerhalb derselben Session mathematisch unmöglich, unabhängig von der Hash-Länge.
- 10-Hex-Hash bleibt erhalten für visuelle Kürze und URL-Freundlichkeit.

### Changed
- `Pseudonymizer` erzeugt jetzt Token im Format `{PREFIX}_{TYPE}_{10-HEX}_{COUNTER}`.
- `MappingTable.restore_text` erkennt das neue Token-Format mit `_\d{3}`-Suffix.

## [1.1.0] - 2026-08-21 (Critical Hardening)

### ⚠️ Breaking Changes

**Token-Format geändert:** Alte `TOKEN_EMAIL_001`-Formate sind NICHT mehr kompatibel mit `TOKEN_EMAIL_<10-HEX>` (SHA-256, 10 Hex-Zeichen).

**Migration für Upgrades von 1.0.x:**
1. `privacy-shield status` zeigt aktive Sessions an.
2. `privacy-shield map --close-all` führt zum Crypto-Shredding alter Mappings.
3. Plugin-Reload: `hermes plugins reload privacy-shield`.
4. Alte `mapping.db` wird NICHT mehr restored. Löschen: `rm ~/.hermes/privacy/mapping.db`

**In-Flight Sessions:** Sessions, die vor dem Upgrade liefen, müssen neu gestartet werden. Alte Tokens werden nicht mehr restored.

### Added
- Unicode-Normalization (NFKC + Homoglyph-Mapping) für (at)/(dot)-Obfuscation.
- 35 neue Patterns (Krypto, DSGVO, Auth-Provider) – Gesamtanzahl 58 Patterns.
- In-Memory Mapping-Table als Primary Mode (disk nur mit Key möglich).
- Cache-Bypass-Tag für Provider-Cache-Invalidation.
- Egress-Whitelist für `restore_text` (nur erlaubte User-Channels).
- Deterministische Tokens mit per-Session Salt und 10-Hex-Hash für Kollisions-Schutz.
- LRU-Eviction für Token-Cache (Default 10.000 Einträge).
- Bucketed Audit-Logging (keine exakten PII-Counts, nur Magnitude-Buckets).

### Security
- ReDoS-Schutz im Credit-Card-Pattern.
- Hash-Collision-Schutz durch 10-Hex-Hash + Session-Salt.
- Logging Side-Channel-Schutz: PII-Counts werden in 1-10 / 11-100 / 101-1000 / 10000+ Buckets geloggt.

### Fixed
- Token-Format-Konsistenz zwischen Pseudonymizer und Mapping-Table (beide jetzt 10-Hex).
- Round-Trip-Restore für alle PII-Typen mit Session-Scope.
- Unicode-Homoglyph-Erkennung für E-Mail-Obfuscation.
