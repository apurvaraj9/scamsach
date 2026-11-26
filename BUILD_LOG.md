# Build log: how ScamSach was built with AI

ScamSach was built in five days (22–26 October 2026) with an AI assistant, **Claude** (Anthropic), working as a pair programmer in a chat. This log records how the AI was used, and, more importantly, **where its output was checked, and where it turned out to be wrong and was corrected**.

## Who did what

| | Me | Claude (AI assistant) |
|---|---|---|
| Product | Problem, audience (parents and older relatives), name, scope, every trade-off decision | Proposed options and their trade-offs |
| Code | Ran everything on my Windows machine, reviewed behaviour, reported bugs and UX problems | Wrote most of the code, tests, eval set and docs |
| Research | Chose between the options it found | Checked current free tiers, API changes and Indian scam/regulatory facts on the web before relying on them |
| Accounts and secrets | Created every account and pasted every key into `.env` or the host's secret settings myself | Never saw a key: it only told me where each one goes |
| Testing | Ran the 13-message live test plan on phone and laptop | Ran unit tests, evals, builds and browser screenshots in its own sandbox before sending each change |

Inside the product, AI is used in two places: an LLM **planner** that chooses which checks to run, and an LLM **judge** that explains the verdict in English and Hindi (Gemini, falling back to Groq). Neither can overrule hard evidence; see the README for the combination policy.

## Rules I kept while working with AI

1. **No secrets in the chat.** Keys went straight into `.env` files or the hosting dashboards; I only confirmed "done".
2. **Nothing was pushed without passing checks:** `pytest`, the offline eval gate, and GitHub Actions (lint, tests, eval gate, Docker build, frontend build, gitleaks secret scan).
3. **"Free" was checked, not assumed.** Every service was checked for a card requirement before use.
4. **The live site is the final judge.** The project only counted as done when the test plan in `docs/TEST_PLAN.md` passed on the deployed website.
5. **Small steps.** When one setup task was too big (five parts at once), I asked for smaller ones. The next mistake was easier to find because of it.

## Timeline

| Day | What happened |
|---|---|
| Thu 22 Oct | Requirements and constraints; research into free tiers and Indian scam patterns; first complete project (backend, agent, frontend, tests, evals, CI, docs) |
| Fri 23 Oct | First local run on Windows; pushed to GitHub; CI green; first fixes |
| Sat 24 Oct | Gemini, Groq, Safe Browsing, VirusTotal, URLhaus and Supabase keys; database schema; header redesign |
| Sun 25 Oct | Google login, history and follow-ups; Langfuse tracing; backend on Render, website on Vercel; **first successful live check at 7:35 PM** |
| Mon 26 Oct | Full live test plan (13 messages + feature checks) on phone and laptop; bug fixes; privacy page; Google login opened to everyone; search-engine basics |

## Where AI output was checked or corrected

### Plans and facts the AI got wrong or out of date

1. **Hosting plan.** The original plan put the backend on Hugging Face Spaces. A check of current pricing showed Docker Spaces now need a paid plan, which breaks the "no card anywhere" rule. We switched to Render's free tier, and I approved the change before any code moved.
2. **Supabase changed in 2026.** New tables are no longer exposed to its Data API automatically. The schema now grants access explicitly (only the backend's service role can write; the anonymous role gets nothing), and the SQL was parsed with a real SQL parser before I ran it.
3. **Wrong command given to me.** The AI told me to run `python scripts\check_setup.py`, which fails with "No module named app"; the correct form is `python -m scripts.check_setup`. The script was then changed so both forms work.
4. **Earlier, the same class of bug in tests.** `pytest` worked in the AI's sandbox (it used `python -m pytest`) but failed on my machine. Fixed by setting the import path in `pyproject.toml`.
5. **A privacy claim that was not fully true.** During testing the AI told me anonymous checks are "never stored". While writing the privacy page it re-read the code and found that a **masked** copy of each result is cached for up to 2 days (under a keyed hash, not a name or IP). It corrected itself, and the privacy page says exactly that.
6. **A wrong diagnosis.** The keep-awake pinger (cron-job.org) failed with "output too large". The AI first blamed a sleeping server and misread the pinger's history table (it took the *start delay* column for the request time). The real cause: while a free Render service is asleep, Render shows **browser-like clients** a large loading page instead of waking the app. Sending the pinger as a script (`User-Agent` and `Accept: application/json` headers) fixed it: the pings now return `200 OK` in under a second.

### AI output inside the product that needed correcting

7. **Hindi spelling.** The free Gemini model's Hindi had mistakes (for example "सैम" for स्कैम, and WhatsApp spelt phonetically in Devanagari). A scam warning with spelling mistakes looks fake itself. The judge prompt now has Hindi rules: correct standard spellings for common words, and brand and tech names (WhatsApp, UPI, OTP) kept in English letters.
8. **Unsafe advice wording.** For a victim who had already paid, the follow-up answer said call 1930 **or** report online. A victim must do **both**, and call the bank too. The prompt now says to do all three.
9. **Wrong advice for the wrong scam.** A fake traffic-challan result told the user to "call the number printed on your card", which only makes sense for bank scams. That step now appears only when the message impersonates a bank or payment app; challan scams point to `echallan.parivahan.gov.in` instead.
10. **Silent fallbacks.** A Langfuse trace showed two AI judge calls for one check: Gemini's reply was unusable and Groq answered instead, but nothing marked it. Unusable replies are now flagged as warnings in the trace, and Gemini gets more room to finish its answer.

### Bugs I found by using the product

11. **A real scam from my own family.** My dad received a fake red-light challan on WhatsApp quoting our real car number, with a government-looking site. It became an evaluation case (D37), vehicle numbers are now masked before the AI, and the result shows a note that a correct vehicle number is not proof.
12. **Header layout.** The first header had crowded, inconsistently styled buttons; it was redesigned.
13. **History stamp colour.** "LIKELY SAFE" showed in red in *My past checks*. A later CSS rule overrode the colour; fixed so scam is red, suspicious amber and likely safe green.
14. **Doubled rate-limit message.** "Too many checks from this connection" appeared twice, because the website added its own sentence and also the server's. The website now shows one message in the chosen language with the wait time. When the AI reviewed its own fix, it found two rarer limits (an account's daily limit, and the site-wide one) would still show the wrong text. The server now sends a reason code for each limit.
15. **Starting over.** Clicking the logo after a check did nothing. It now clears the page, as if the site had just been opened.
16. **One unexplained error.** A check failed once with "Something went wrong" while a new version was being deployed. The server logs showed the requests succeeded and were counted correctly, and a retest worked. It was treated as a one-off during the deploy, not papered over.

### Human mistakes that the design caught

17. **Typo in a setting.** I typed `5f` instead of `5` for the hourly limit on Render. The backend's typed configuration refused to start instead of running with a broken limit, and Render kept the previous version live.
18. **A missing login secret.** Google login failed with "missing OAuth secret": I had pasted the Client ID into Supabase but not the Client secret.
19. **Tests that depended on my machine.** Two tests failed because they read my personal `.env` (where I had raised the limits for testing). I stopped and refused to continue until that was fixed. Tests now ignore `.env` completely.

### After launch

20. **Who built this?** A visitor landing on the site could not tell who built it or how. The footer now reads "Built by Apurva Raj · How it works · GitHub · Privacy", and a new About page explains the agent step by step.
21. **Official links that were hard to use.** The guide's "where to check yourself" list already linked to official sites, but each link was a whole sentence (for example, the courier sentence linked only to India Post), and 1930 could not be tapped to call. Each official site is now its own clear button, 1930 is tap-to-call, and a small check in the code makes sure only `.gov.in` / `.nic.in` addresses and the 1930 helpline can ever become links there.

22. **The free hours ran out.** In late November Render suspended the backend, and my two other projects with it, until the next month. All free services in a Render workspace share 750 hours a month. ScamSach and my weather-routing project were both pinged every 10 minutes to stay awake, which needs about 1,488 hours. The AI had asked, when setting up the pinger, whether I had other free services on Render, but it did not follow up when I didn't answer; my other project's README even warned that the trick only works for a single service. Fix: the ScamSach backend moved to Vercel's free plan as a Python function (no hours pool, no long sleep, so no pinger is needed), all 10-minute pings were removed, and the two other projects now sleep when idle, using a small fraction of Render's 750 hours. Moving to serverless also exposed a subtle security point: on Vercel a visitor can send a fake `CF-Connecting-IP` header, so the rate limiter now trusts only Vercel's own `X-Real-IP` there, with a test.

## How the agent's quality was measured

- **52 labelled messages** (English, Hindi, Hinglish; scams of 15+ types and genuine OTPs, alerts, deliveries and family texts). The **holdout** set was written before any rule tuning and never tuned on.
- Before tuning, dev-set scam recall was 83%. After tuning: dev 100%, holdout 100% scam recall with 0% false positives. Holdout exact accuracy was 86%, and it did not change during tuning, a sign the rules did not overfit.
- CI fails the build if scam recall drops below 90% or false positives rise above 10%.
- **Live test plan:** all 13 messages passed on the deployed site (every scam flagged, every genuine message "likely safe"), plus checks for history, follow-ups, masking, deletion, caching, rate limiting, feedback, Hindi, phone layout and tracing.

## What I learned

- AI is fast at producing a complete, tested system, but **its claims about the outside world go stale**: free tiers, API defaults and model names change. Checking them against current sources saved the project twice (Hugging Face and Supabase).
- **The AI was most useful when I made it show evidence:** logs, traces, test output and screenshots. Its two wrong explanations (the pinger and the privacy claim) were both caught by looking at real data rather than accepting the first answer.
- **Deterministic rules plus an LLM** beat either alone: rules give explainable, injection-proof hard evidence; the LLM handles new wording and writes the explanation a parent can read.
