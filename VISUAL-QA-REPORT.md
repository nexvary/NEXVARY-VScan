# Stage 2000 visual QA

Playwright 1.65.3 and system Chromium exercised a real Uvicorn instance backed by a fresh seeded SQLite database. The browser captured **160 full-page screenshots** across ten routes, two locales, two themes and four viewports: 1920 × 1080, 1366 × 768, 768 × 1024 and 390 × 844.

Routes: sign-in, dashboard, targets, scan center, reports, team approval/audit, About System, About Developer, assessment details and executive report. Fixtures included three assets, two completed assessments, one failed assessment, one pending assessment, five finding severity levels, assessment history, audit records and two roles. All data was labeled as synthetic. No external assessment was run to populate these screens.

Checks covered persistent language and theme selection, document direction, local images, mobile navigation, absence of horizontal document overflow, dashboard quality with populated status and finding charts, translated report heading, logout and administrator route denial for the analyst. Manual review of representative screenshots found legacy dark-surface rules overriding the light palette and a generic metric class overriding meter heights. The final matrix includes checks for the corrected workspace background and meter height.

The [fixture generator](qa/seed_visual.py) refuses an existing database file. The [browser runner](qa/visual_check.py) expects the fixture IDs and credentials it creates. Comprehensive accessibility qualification, print layout across browser engines and complete translation of built-in finding prose remain open. Evidence and user-supplied text retain the source language.
