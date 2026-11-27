# ITCS Guard — Idea Brief

**For:** our MoMo mentor and our business-communication teammate
**Contest:** MoMo Tech Contest 2026 — *"Imagine The Future Workspace: Human Centered. AI Powered."*
**Status:** concept and early prototype · draft v1 · 24 Nov 2026

> **One sentence:** ITCS Guard is a browser extension that tells you, in plain
> language, **what a piece of code or a command will really do before you run
> it**. It catches the "copy-paste-and-run" scams that antivirus and email
> filters miss, and your data never leaves your computer.

---

## 1. The story in 30 seconds

Linh is an accountant. One morning a website shows her what looks like a normal
"I'm not a robot" check. It says: *"To verify, press Windows + R, press Ctrl + V,
then Enter."* She does it. Without her noticing, the page had copied a hidden
command onto her clipboard. In under a second, a program that steals her saved
passwords, banking sessions and e-wallet logins starts running.

No file was downloaded and no attachment was opened, so her antivirus saw nothing
unusual. **Linh herself ran the attack.**

Minh is a junior developer. He asks an AI chatbot for a setup script, finds a
snippet on a forum, and pastes both into his terminal at work. One line quietly
sends the company's secret keys to an unknown server.

Both made the same mistake, and it's the most common one at work today: **running
something they couldn't read.**

## 2. The problem

| | What's happening | Why it matters |
|---|---|---|
| **A new kind of scam is growing fast** | "ClickFix" / fake-CAPTCHA attacks trick people into pasting commands themselves. ESET reported a **~500% rise** in H1 2025, making it one of the most-blocked attack types. Microsoft reported it as a **leading way attackers first get into organisations** in 2025.¹ | Traditional defences (email filters, file scanners) are built to inspect files and links. This attack uses neither. |
| **Fraud losses in Vietnam keep rising** | Ministry of Public Security figures put online-fraud losses at **over VND 8 trillion in 2025**, about double 2024.² Scams are increasingly industrial and AI-assisted. | Every stolen password or e-wallet session is a direct financial risk for users of payment apps like MoMo. |
| **The workplace now runs on copy-paste** | Developers and office staff copy code and commands from AI chatbots, forums and chat groups. Surveys report that **almost all developers distrust AI-generated code, yet roughly half don't fully review it** before using it.³ | Speed has outpaced understanding. People need a quick second opinion, not a security degree. |

**The root problem isn't technology. It's understanding.** People are asked to
run text they can't read, and nothing helps them understand it at the moment
they decide.

## 3. Our solution: ITCS Guard

A free browser extension (Chrome / Edge first) that acts like a **"nutrition
label" for code**.

### What the user experiences

1. **Clipboard guard (for everyone).** When a website secretly puts a dangerous
   command on your clipboard, ITCS Guard pauses it and shows:
   > ⚠️ *This website just copied a command that would download and run a
   > program on your computer. Real CAPTCHA checks never ask you to do this.*
   > **[Clear clipboard]** · [Show details]
2. **Scan button on code (for developers).** On GitHub, StackOverflow,
   ChatGPT, Gemini and similar sites, every code block gets a small badge. One
   click shows a verdict and a short explanation, e.g. *"Reads your secret keys →
   sends them to the internet (line 12)."*
3. **Right-click → "Is this code safe?"** on any selected text, anywhere.

Results come in **Vietnamese and English**, written for humans, with the exact
lines highlighted as proof.

### The four principles behind it

| Principle | In practice |
|---|---|
| **Human-centered** | It explains instead of just blocking. The user stays in control and learns to recognise the pattern next time. |
| **AI-powered** | An on-device AI model ("µMal") reads the *behaviour* of the code (what it touches, where data goes), not just keywords. |
| **Private by design** | All analysis runs inside the browser. No code, clipboard content or browsing data is ever uploaded. |
| **Honest** | It shows evidence and a confidence level, never a fake "100% safe". "No danger found" means exactly that, not a guarantee. |

## 4. How it works (non-technical)

Think of it as a translator plus a detective:

1. **Translate.** The extension turns code (Python, shell commands, PowerShell;
   JavaScript next) into a simple, universal list of *actions*: "reads a
   password file", "downloads something", "runs a program", "sends data out".
   We call this list **MalIR**.
2. **Investigate.** Clear rules catch well-known dangerous combinations
   (for example "download → run"). For grey-zone cases, the AI model weighs the
   whole pattern of actions.
3. **Explain.** It shows a verdict (*Low signal · Review · Suspicious · High
   risk*) plus the specific actions and lines that triggered it.

**One important design rule:** the AI may *raise* a warning in an unclear case,
but it can never *hide* a danger the rules already found. This keeps the system
predictable and trustworthy.

## 5. Why this is different

| Alternative | Its limitation | ITCS Guard |
|---|---|---|
| Antivirus | Inspects files; a pasted command often looks like normal user activity | Steps in **before** the user pastes, at the moment of decision |
| Asking ChatGPT "is this safe?" | Sends your code to a third party, can be talked out of it, gives no proof | Local, private, evidence-based, consistent |
| Corporate security training | Once a year, easily forgotten | Teaches at the exact moment of risk ("just-in-time" learning) |
| Code-security tools for companies | Built for security teams, slow and expensive | One-click, free, for everyday users and developers |

Underneath, this isn't a weekend hack. The repository is an existing,
documented research project (ITCS, open source, MIT licence) with a custom
behaviour language, a working in-browser AI model, automated tests and a public
web demo. The contest work turns that research engine into a product people
can actually use.

## 6. Why it fits MoMo and this contest

- **Contest themes:** the brief lists **cybersecurity** and **anti-fraud** as focus
  areas. ITCS Guard sits right where they overlap.
- **"Future workspace":** in the AI era, everyone at work handles code and
  commands, not only engineers. The tool protects the human at the keyboard.
- **MoMo's users and staff:** stolen browser sessions and passwords lead
  directly to e-wallet and banking fraud. Protecting the device protects the
  wallet.
- **Scales cheaply:** because it runs on the user's device, serving 10 users or
  10 million costs about the same. There are no servers to run and no user data
  to store or leak.

## 7. Impact and growth potential

**Who benefits**

| Group | Benefit |
|---|---|
| Everyday internet users | Protection from ClickFix-style scams, with explanations in Vietnamese |
| Developers and students | A quick safety check on code from AI, forums and packages |
| Companies (incl. MoMo internally) | Fewer incidents caused by copy-paste. Optional company rollout via browser policy |

**How we'd measure success (pilot targets, to be set with the mentor)**
- Number of dangerous clipboard writes intercepted
- Share of warnings users agree with (fewer false alarms means more trust)
- Detection rate on a public set of known scam commands vs. normal commands
- Users who said they "understood why" after seeing a warning

**Possible paths after the contest**
1. **Free consumer extension**, positioned as a public-good anti-fraud tool
   (CSR / brand trust).
2. **Enterprise edition:** central policy, company allow-lists, reports for
   IT teams.
3. **Engine licensing / integration:** the same analysis engine could check
   scripts inside developer tools, CI pipelines or partner apps.

## 8. What we're honest about

The mentor will ask about these, so we say them first.

- **The AI model is young.** It's trained on a small, carefully built set of
  examples. Our deterministic rules carry most of the weight today, and the AI
  helps in grey areas. We won't claim real-world accuracy figures we haven't
  measured.
- **It can be evaded.** A determined attacker can hide code. Our goal is to
  stop the large volume of common scams, not to replace a security team.
- **Language coverage is growing.** Python works today. Shell/PowerShell (the
  scam case) and JavaScript are what we build for the contest.
- **It's a second opinion, not a guarantee.** The interface never says "safe".
  It says "no danger found".

## 9. Where we are and what's next

| Done (existing research project) | To build for the contest (by early Dec) |
|---|---|
| Behaviour language (MalIR) and detection rules | Chrome/Edge extension wrapper |
| On-device AI model running in the browser | Shell & PowerShell understanding (the scam case) |
| Public web demo for Python code | Clipboard guard |
| Automated tests, open-source repo | Scan badges on GitHub / StackOverflow / AI chat sites |
| | Vietnamese / English explanations, demo video, slides |

Contest milestones (to confirm): registration by **27 Nov**, qualifying
submission around **3 Dec**, final at **MoMo TechDay, 11 Dec 2026**.

## 10. What we'd like from our mentor

1. **Problem fit:** from MoMo's side, is ClickFix / copy-paste fraud a real pain
   point for users or staff? Should we lead with **consumers** or **workplaces**?
2. **Story:** which hook lands better with judges, *"Linh the accountant"*
   (anti-fraud) or *"Minh the developer"* (AI-era workplace)?
3. **AI claim:** is "on-device AI + explainable rules" enough to count as
   "AI is core", or should we add an optional AI assistant for plain-language
   explanations?
4. **Feasibility:** any concerns about judges installing an extension? We plan
   a Chrome Web Store link plus a simple backup install guide and a web demo.

---

## Appendix A — Notes for our business-communication teammate

**Core message (repeat it everywhere):**
> *"See what code will do — before it does it."*
> *(VI suggestion: "Hiểu đoạn mã trước khi nó chạy.")*

**Three supporting messages**
1. **It stops the scam antivirus can't see.** You are the last line of defence,
   and we stand right next to you.
2. **It explains, not just blocks.** Every warning teaches you something.
3. **Your code never leaves your computer.** Private by design.

**Tone:** calm, protective, never scary. Think "a careful friend looking over
your shoulder", not "alarm siren". Avoid jargon. Don't say "malware detection
engine", say "it reads what the code will do".

**Words to avoid (they overclaim):** "100% safe", "guaranteed", "blocks all
malware", "replaces antivirus".

**Suggested 3-minute video arc**
1. 0:00–0:30: Linh falls for a fake CAPTCHA (re-enacted on a safe demo page).
2. 0:30–1:15: Same scene with ITCS Guard. The warning appears and she clears the clipboard.
3. 1:15–2:00: Minh scans an AI-generated script and sees "sends secret keys to
   the internet, line 12".
4. 2:00–2:40: How it works (translate → investigate → explain) and the privacy promise.
5. 2:40–3:00: Impact, scale, call to action.

**Slide outline (max 10 pages, locked after submission)**
1. Title + one-liner · 2. Linh's story · 3. Problem and data · 4. Solution ·
5. Live product screens · 6. How it works · 7. Why different · 8. Impact and
scale · 9. Honest limits and roadmap · 10. Team and ask

## Appendix B — Glossary

| Term | Plain meaning |
|---|---|
| **ClickFix / fake CAPTCHA** | A scam page that tricks you into pasting and running a hidden command yourself |
| **Clipboard** | Where copied text is stored until you paste it |
| **Browser extension** | A small add-on that runs inside Chrome/Edge |
| **MalIR** | Our "universal action list" that turns any code into plain actions |
| **µMal** | Our small AI model that runs on your device and judges patterns of actions |
| **On-device / local** | Processing happens on your computer, nothing is uploaded |
| **False positive** | A warning on something that was actually harmless |

## Sources (verify before quoting in slides)

1. ESET Threat Report H1 2025 (ClickFix / FakeCAPTCHA growth); Microsoft Digital
   Defense Report 2025 / Microsoft Threat Intelligence on ClickFix as an
   initial-access method.
2. Ministry of Public Security (A05) figures on online fraud losses, as reported
   by VnEconomy, VietnamNet and VOV (2024–2025).
3. Sonar developer survey and Stack Overflow Developer Survey on trust in and
   review of AI-generated code.

*Figures above were collected from news and vendor summaries and must be
checked against the original reports before final use.*
