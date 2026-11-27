# ITCS Guardian — Idea Brief v2

**For:** our MoMo mentor and our business-communication teammate
**Contest:** MoMo Tech Contest 2026 — *"Imagine The Future Workspace: Human Centered. AI Powered."*
**Status:** concept + early prototype · draft v2 · 24 Nov 2026
**Change from v1:** pivoted from an on-demand *code checker* to an always-on, privacy-first *safety agent*. The v1 code analyser becomes one of the agent's tools. See [v1](IDEA_BRIEF.md) for comparison.

> **One sentence:** ITCS Guardian is an AI safety agent that lives in your
> browser and **speaks up at the exact moment you are about to be tricked**.
> That might be when you're about to paste a hidden command, install a
> remote-control app for a "police officer", or type your banking password
> into a fake page. It explains why, lets you decide, and runs entirely on your
> device.

---

## 1. The story in 45 seconds

Mrs. Lan, 52, an accountant, gets a call from a "police officer". He says
her ID is linked to a money-laundering case. To "cooperate", she must open a
website and follow instructions.

The site looks official. It asks her to install a "support tool" (in reality
a remote-control app). Then it asks her to press **Windows + R**, paste a
"verification code", and finally log in to her bank "to check the account".

**Each step looks harmless on its own.** No virus is attached, no link is on
a blacklist yet, and Mrs. Lan clicks every button herself. By the end, the
scammer controls her computer and her money.

Now replay the scene with **ITCS Guardian**:

1. At the "official" website: *"This page claims to be a government agency,
   but it was created 3 days ago and isn't on a .gov.vn domain."*
2. At the download: **pause.** *"You're about to install a remote-control app.
   Police and banks never ask you to do this. Scammers do."*
3. At the clipboard: **block.** *"This page secretly copied a command that
   would download and run a program on your computer."*
4. At the bank login: *"Someone may be watching your screen. Are you on a
   call with a stranger who told you to do this?"*

Mrs. Lan stops at step 2. **Nothing was blocked behind her back. She
understood, and she chose.**

## 2. The problem

| | What's happening | Why it matters |
|---|---|---|
| **Fraud now targets people, not machines** | Vietnamese online-fraud losses were reported at **over VND 8 trillion in 2025**, about double 2024. Top scripts: impersonating police and banks, fake investments, fake prizes. Scams are increasingly industrial and AI-assisted.¹ | The victim performs every step. Antivirus sees "normal user activity". |
| **"Do it yourself" attacks are exploding** | ClickFix / fake-CAPTCHA attacks, where a page tells you to paste a hidden command, grew **~500% in H1 2025** (ESET). Microsoft reported them as a **leading initial-access method** in 2025.² | No file, no attachment, no link reputation, so traditional filters are blind. |
| **Remote-control apps are the scammer's favourite tool** | Fraud scripts commonly push victims to install remote-access or fake "government" apps, then empty accounts while the victim watches.¹ | The app itself is legitimate, so it's never flagged. |
| **The workplace runs on copy-paste** | Staff copy commands and scripts from AI chats, forums and chat groups. Surveys report most developers distrust AI-generated code, yet about half don't fully review it.³ | Speed has outpaced understanding at work too. |

**Root cause:** existing defences ask *"is this file or link bad?"*. Modern
scams succeed because nobody asks *"does this sequence of actions make sense
for this person, right now?"*

## 3. The solution: ITCS Guardian

An **AI agent** inside Chrome/Edge that follows a simple loop:

| Step | What the agent does |
|---|---|
| **Sense** | Watches only for *risky moments*: a page writing to your clipboard, a download of an executable or remote-control app, a login/payment form, a page impersonating an authority, code you're about to copy |
| **Think** | Combines signals across steps (*"authority impersonation → remote-control install → bank login"*) using rules, our on-device behaviour model, and a scam-pattern library |
| **Act** | Responds on an **intervention ladder**, always the lightest step that keeps the user safe |
| **Explain** | Tells the user why in plain Vietnamese/English, with the evidence |

### The intervention ladder

| Level | When | Example |
|---|---|---|
| 0 · Note | Low-risk signal | Logged on the user's own "what I saw" page, no interruption |
| 1 · Nudge | Something unusual | Small banner: *"This site is 3 days old."* |
| 2 · Pause & confirm | Likely scam step | Full-page pause: *"Police never ask you to install apps. Continue anyway?"* |
| 3 · Block | Clear, high-confidence danger | Malicious clipboard command cleared, with a one-click "show me what it was" |

The user can **always override** levels 1–2. Level 3 is reserved for
concrete, explainable evidence.

### Core scenarios for the contest demo

| # | Scenario | Signals combined |
|---|---|---|
| S1 | **Fake CAPTCHA / ClickFix** | Page text tells you to press Win+R + clipboard write of a PowerShell download-and-run command |
| S2 | **Impersonation + remote control** | Authority keywords + new/odd domain + remote-access app download |
| S3 | **Fake login / payment page** | Login form on a look-alike domain of a bank/e-wallet |
| S4 | **Risky script at work** | Script copied from an AI chat or forum that sends secret keys to the internet |

## 4. Human-centered by design

The word *monitoring* is the biggest risk to this idea. We design against it
on purpose. Our promise to users:

| Principle | What it means in practice |
|---|---|
| **Guardian, not watcher** | No screen recording, no keylogging, no full browsing history. The agent wakes only on specific risky events |
| **Your data stays on your device** | All detection runs locally. Nothing is uploaded by default |
| **Transparent** | A "What Guardian saw" page lists every signal and decision. Users can review and clear it |
| **You stay in control** | Each sensor can be switched off. Warnings can be overridden. The agent advises; it doesn't decide for you |
| **Honest** | It never says "safe", only "no danger found". Every warning cites its evidence |
| **Compliant** | Designed around Vietnam's personal-data rules (Decree 13/2023/ND-CP and the Personal Data Protection Law; to be verified with the mentor) |

## 5. How it works (non-technical)

```mermaid
flowchart LR
  A["Sensors in the browser: page, clipboard, downloads, forms"] --> B["Event timeline (on device)"]
  B --> C["Agent reasoning: scam-pattern rules + ITCS command/code analyser + on-device AI model"]
  C --> D["Intervention ladder: note, nudge, pause, block"]
  D --> E["Plain-language explanation; the user decides"]
```

- **ITCS analyser** (already built, from our research project): reads a command
  or script and lists what it would *do* ("downloads a file → runs it",
  "reads secret keys → sends them out"), with line-level evidence. It runs
  locally and never executes the code.
- **Scam-pattern library:** human-readable recipes for known Vietnamese scam
  scripts (impersonation, remote control, fake payment), maintained like
  virus signatures but for *behaviour*.
- **Context reasoning:** links events over minutes, so a harmless step plus a
  harmless step can add up to a dangerous story.
- **Optional language model for explanations:** an on-device model (e.g. the
  model built into Chrome, to be validated) rewrites evidence into friendly
  sentences. It never decides the verdict alone.

**Design rule carried over from ITCS:** AI may *raise* concern in unclear
cases, but it can never *hide* concrete evidence found by the rules.

## 6. Why this is different

| Existing protection | What it does | Gap ITCS Guardian fills |
|---|---|---|
| Antivirus / EDR | Detects malicious files and processes | Scams use legitimate apps and the user's own hands |
| Google Safe Browsing / SmartScreen | Blocks known-bad links | New scam pages live for hours. Pasted commands have no URL |
| Bank OTP / biometrics | Verifies *who* is acting | Doesn't help when the real owner is being manipulated |
| Awareness training | Teaches patterns once a year | Forgotten at the moment of pressure. We teach *in the moment* |
| Asking a chatbot | Explains when asked | Victims don't ask mid-scam. It's also not private or consistent |

**In one line:** others check *things*; ITCS Guardian understands *situations*.

## 7. Why it fits MoMo and the contest

- **Contest themes:** squarely *cybersecurity* and *anti-fraud*, and literally
  "human-centered, AI-powered".
- **Protects the wallet before money moves:** most fraud losses happen after
  the victim has been manipulated on their own device. Guardian intervenes
  earlier in the chain than any payment-side check.
- **Future workspace:** the same agent protects employees from ClickFix and
  risky scripts, a top way attackers get into companies.
- **Scales at near-zero marginal cost:** on-device processing means no servers
  per user and no central store of sensitive data to leak.

## 8. Impact and growth potential

| Group | Benefit |
|---|---|
| Everyday users, especially older and less technical people | A calm "second opinion" at the moment of pressure, in Vietnamese |
| Employees and companies | Fewer incidents from ClickFix, remote-control scams and copy-pasted scripts. Central rollout via browser policy |
| Financial apps (e.g. MoMo) | Fewer fraud cases reaching the payment step. Potential to share *anonymous* scam-pattern updates |

**Pilot metrics (to agree with the mentor)**
- Scam steps paused or blocked, and how many users stopped after a pause
- False-alarm rate (warnings users rejected as wrong)
- Demo scenario coverage: S1–S4 detected, zero alerts on a benign browsing set
- "I understood why": user rating after each warning

**Paths after the contest**
1. **Free consumer extension**, a public-good anti-fraud tool (brand trust / CSR).
2. **Enterprise edition:** admin policies, allow-lists, anonymous incident reports.
3. **Engine and pattern library integration** for partner apps (e.g. wallet
   apps checking risky context before a transfer).
4. **Desktop companion** (future): extends sensing to the Windows Run dialog
   and terminal, with the same privacy charter.

## 9. What we're honest about

- **False alarms are the enemy of trust.** We start conservative: few
  scenarios, high-confidence evidence, and the lightest intervention that works.
- **It won't catch everything.** Phone-only scams and brand-new scripts can slip
  through. Guardian is one layer, not a replacement for banks' or police
  measures.
- **The AI model is young.** It's trained on a small, carefully built set of
  examples. Rules and evidence carry most of the weight today. We won't claim
  accuracy numbers we haven't measured.
- **Browser first.** For the contest, sensing stays inside the browser. Watching
  the whole computer needs more trust, permissions and testing, so it's
  roadmap only.
- **Privacy is a product feature, not a footnote.** If a design choice weakens
  it, we drop the feature.

## 10. Where we are and what's next

| Already built (ITCS research project) | To build for the contest |
|---|---|
| Behaviour language + detection rules for code | Browser extension: sensors, event timeline, intervention UI |
| On-device AI model running in the browser | PowerShell/shell understanding (the ClickFix case) |
| Public web demo, automated tests, open-source repo | Scam-pattern library for S1–S4 |
| | Context reasoning across steps |
| | "What Guardian saw" transparency page, VI/EN copy |
| | Safe demo pages re-enacting each scam for the video |

Contest milestones (to confirm): registration by **27 Nov**, qualifying
submission around **3 Dec**, final at **MoMo TechDay, 11 Dec 2026**.

**Deliverables for qualifying:** live extension (Web Store link + backup
install guide), source zip + README, ≤10-page slides, ≤3-minute video, 1-page
access PDF.

## 11. What we'd like from our mentor

1. **Problem priority:** which scam scripts hurt MoMo users most today? Should
   S2 (impersonation + remote control) lead the story?
2. **Privacy line:** is our "event-triggered, on-device, transparent" charter
   enough to avoid a *surveillance* perception for judges and users?
3. **AI depth:** is "agent = rules + on-device model + optional on-device LLM
   explanations" convincing as *AI-core*, or should we show more autonomous
   reasoning?
4. **Consumer vs workplace:** pitch to families (Mrs. Lan) or companies
   (employee protection)? Or both, with one as the lead?
5. **Data:** can MoMo share public, anonymised scam patterns or examples we
   may use to build the pattern library?

---

## Appendix A — Notes for our business-communication teammate

**Core message**
> *"A guardian that speaks up before you get scammed."*
> *(VI suggestion: "Lên tiếng trước khi bạn bị lừa.")*

**Three supporting messages**
1. **It understands the situation, not just the file.** Scams are a story, and
   Guardian reads the whole story.
2. **It explains, and you decide.** No silent blocking, no lectures. Just the
   right sentence at the right moment.
3. **Your data never leaves your device.** A guardian, not a watcher.

**Vocabulary**

| Say | Avoid |
|---|---|
| protect, guard, companion, speak up, pause | monitor, track, surveil, spy, record |
| "no danger found" | "safe", "100%", "guaranteed" |
| "helps you decide" | "blocks everything", "replaces antivirus" |

**Tone:** a calm, caring family member, not an alarm siren. Short sentences,
everyday Vietnamese, no jargon.

**Suggested 3-minute video arc**
1. 0:00–0:35: Mrs. Lan's phone call and the fake police site (safe re-enactment).
2. 0:35–1:30: The same scene with Guardian: nudge, then pause at the
   remote-control download. She hangs up.
3. 1:30–2:05: Quick cuts: ClickFix clipboard block (S1), fake bank page (S3),
   risky script at work (S4).
4. 2:05–2:40: How it works (sense → think → act → explain) + the privacy promise
   and the "What Guardian saw" page.
5. 2:40–3:00: Impact for users, companies and MoMo. Call to action.

**Slide outline (max 10 pages, locked after submission)**
1. Title + one-liner · 2. Mrs. Lan's story · 3. Problem and data · 4. Why
current defences miss it · 5. Guardian: sense–think–act–explain · 6. Live
product screens (ladder + transparency page) · 7. Privacy charter ·
8. Impact and scale · 9. Honest limits and roadmap · 10. Team and ask

## Appendix B — Glossary

| Term | Plain meaning |
|---|---|
| **AI agent** | Software that notices what's happening, reasons about it and takes an action, here only to warn or pause |
| **Social engineering** | Tricking a person into doing the harmful step themselves |
| **ClickFix / fake CAPTCHA** | A scam page that tricks you into pasting and running a hidden command |
| **Remote-control app** | Legitimate software that lets someone else control your computer, often abused by scammers |
| **Intervention ladder** | Graded responses: note → nudge → pause → block |
| **On-device** | Processing happens on your computer; nothing is uploaded |
| **ITCS analyser** | Our tool that explains what a command or script would do, without running it |
| **False alarm** | A warning about something that was actually harmless |

## Sources (verify before quoting in slides)

1. Ministry of Public Security (A05) figures and common scam scripts, as
   reported by VnEconomy, VietnamNet, VOV and Viet Nam News (2024–2025).
2. ESET Threat Report H1 2025 (ClickFix / FakeCAPTCHA); Microsoft Digital
   Defense Report 2025 / Microsoft Threat Intelligence.
3. Sonar developer survey and Stack Overflow Developer Survey on trust in and
   review of AI-generated code.

*Figures come from news and vendor summaries and must be checked against the
original reports before final use. Legal references in §4 must be confirmed.*
