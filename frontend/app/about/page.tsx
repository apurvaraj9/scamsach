"use client";

import Link from "next/link";
import { useApp } from "@/lib/app-context";
import { PROJECT_REPO } from "@/lib/official";

// Who built ScamSach and how it works, in plain words, for visitors and
// recruiters. Keep the numbers in step with the README (tests, eval set).
const README = `${PROJECT_REPO}#readme`;
const BUILD_LOG = `${PROJECT_REPO}/blob/main/BUILD_LOG.md`;

const CONTENT = {
  en: {
    title: "About ScamSach",
    intro:
      'ScamSach ("Scam hai ya sach?") is a free tool that checks a suspicious SMS, WhatsApp message, link or UPI request the way a security analyst would, and explains the answer in plain English or Hindi.',
    whyTitle: "Why I built it",
    why: [
      "My father once received a WhatsApp message about a red-light challan. It quoted our real car number and linked to a website that looked like a government site. It was a scam.",
      "Parents and older relatives get messages like this every day. I wanted a checker they can use in Hindi or English, that shows its evidence instead of just a score, hides personal details, and tells them exactly what to do next.",
    ],
    whoTitle: "Who built it",
    who: "Built by Apurva Raj, a B.Tech computer science graduate and former SOC (security operations) analyst. ScamSach applies the same triage steps an analyst uses on a suspicious alert to everyday messages.",
    howTitle: "How it works",
    steps: [
      [
        "Hide personal details",
        "Phone numbers, account and card numbers, UPI IDs, OTPs and vehicle numbers are replaced with labels like [PHONE_1] before any AI sees the message.",
      ],
      [
        "Plan the checks",
        "An AI planner decides which checks this message needs. Guardrails remove anything unsafe and always add the essential link checks.",
      ],
      [
        "Run the checks",
        "Links are looked up (never opened) in Google Safe Browsing, VirusTotal and URLhaus; website age comes from the public domain registry; short links are expanded safely; look-alike bank and government addresses and known scam wording are detected.",
      ],
      [
        "Score with rules",
        'Clear rules add up the evidence. Hard evidence, such as a link already known to be dangerous, always means "scam", and no wording in the message can talk the system out of it.',
      ],
      [
        "Explain",
        "An AI judge writes the explanation in English and Hindi. It is shown only when it agrees with the evidence, followed by exact next steps: 1930, cybercrime.gov.in or Chakshu, with ready-to-paste report text.",
      ],
    ],
    stackTitle: "Built with",
    stack: [
      "Agent: Python, LangGraph and FastAPI, streaming each step live to the page",
      "AI: Google Gemini, with Groq as an automatic backup, and a rules-only mode if both are unavailable",
      "Website: Next.js and TypeScript, made for phones and readable in Hindi",
      "Data and login: Supabase (Postgres and Google login)",
      "Quality: 77 automated tests, a 52-message evaluation set with a held-out part, GitHub Actions on every change, and Langfuse tracing of every agent step",
      "Hosting: Render (server) and Vercel (website), on free plans",
    ],
    aiTitle: "Built with AI, checked by a person",
    ai: "ScamSach was built with an AI assistant (Claude) as a pair programmer. The build log records how AI was used and every place its output was checked or corrected.",
    linksTitle: "Read more",
    links: [
      ["Source code and architecture (GitHub)", README],
      ["Build log: how AI was used and checked", BUILD_LOG],
    ],
    privacy: "How ScamSach handles your data",
    disclaimer:
      "ScamSach is a free, non-commercial project. It is not connected to any bank, police force or government body. Its results are guidance, not a guarantee.",
    cta: "Check a message now",
  },
  hi: {
    title: "ScamSach के बारे में",
    intro:
      'ScamSach ("Scam है या सच?") एक मुफ़्त टूल है जो किसी संदिग्ध SMS, WhatsApp संदेश, लिंक या UPI रिक्वेस्ट को एक साइबर सुरक्षा विशेषज्ञ की तरह जांचता है, और नतीजा आसान हिंदी या अंग्रेज़ी में समझाता है।',
    whyTitle: "मैंने इसे क्यों बनाया",
    why: [
      "एक बार मेरे पापा को WhatsApp पर रेड लाइट चालान का संदेश आया। उसमें हमारी गाड़ी का असली नंबर था और एक सरकारी जैसी दिखने वाली वेबसाइट का लिंक था। वह धोखा था।",
      "माता-पिता और बुज़ुर्गों को रोज़ ऐसे संदेश आते हैं। मेरा मकसद ऐसा टूल बनाना था जिसे वे हिंदी या अंग्रेज़ी में इस्तेमाल कर सकें, जो सिर्फ़ स्कोर नहीं बल्कि सबूत दिखाए, निजी जानकारी छुपाए, और साफ़ बताए कि आगे क्या करना है।",
    ],
    whoTitle: "किसने बनाया",
    who: "इसे Apurva Raj ने बनाया है: B.Tech कंप्यूटर साइंस ग्रेजुएट, और पहले SOC (सिक्योरिटी ऑपरेशंस) एनालिस्ट। ScamSach रोज़मर्रा के संदेशों पर वही जांच के कदम अपनाता है जो एक एनालिस्ट किसी संदिग्ध अलर्ट पर अपनाता है।",
    howTitle: "यह कैसे काम करता है",
    steps: [
      [
        "निजी जानकारी छुपाना",
        "किसी भी AI के देखने से पहले फ़ोन नंबर, खाता और कार्ड नंबर, UPI ID, OTP और गाड़ी के नंबर की जगह [PHONE_1] जैसे लेबल लगा दिए जाते हैं।",
      ],
      [
        "जांच की योजना",
        "एक AI प्लानर तय करता है कि इस संदेश के लिए कौन-सी जांचें चाहिए। सुरक्षा नियम कुछ भी असुरक्षित हटा देते हैं और ज़रूरी लिंक जांचें हमेशा जोड़ते हैं।",
      ],
      [
        "जांच करना",
        "लिंक खोले नहीं जाते, सिर्फ़ Google Safe Browsing, VirusTotal और URLhaus पर जांचे जाते हैं; वेबसाइट कितनी पुरानी है यह सार्वजनिक डोमेन रजिस्ट्री से पता चलता है; छोटे लिंक सुरक्षित तरीके से खोले बिना पढ़े जाते हैं; बैंक और सरकारी पतों की नकल और धोखे वाले शब्द पहचाने जाते हैं।",
      ],
      [
        "नियमों से स्कोर",
        'साफ़ नियम सबूत जोड़ते हैं। पक्का सबूत, जैसे पहले से खतरनाक माना गया लिंक, हमेशा "धोखा" होता है, और संदेश में लिखी कोई बात इसे बदल नहीं सकती।',
      ],
      [
        "समझाना",
        "एक AI जज हिंदी और अंग्रेज़ी में समझाइश लिखता है। यह तभी दिखाई जाती है जब सबूत से मेल खाए, और उसके बाद आगे के साफ़ कदम: 1930, cybercrime.gov.in या चक्षु, पेस्ट करने के लिए तैयार रिपोर्ट के साथ।",
      ],
    ],
    stackTitle: "किससे बना है",
    stack: [
      "एजेंट: Python, LangGraph और FastAPI, जो हर कदम सीधे पेज पर दिखाते हैं",
      "AI: Google Gemini, बैकअप के तौर पर अपने-आप Groq, और दोनों न मिलें तो सिर्फ़ नियमों वाला मोड",
      "वेबसाइट: Next.js और TypeScript, फ़ोन के लिए बनी और हिंदी में पढ़ने लायक",
      "डेटा और लॉग इन: Supabase (Postgres और Google लॉग इन)",
      "गुणवत्ता: 77 ऑटोमेटेड टेस्ट, 52 संदेशों का मूल्यांकन सेट (एक अलग रखे हिस्से के साथ), हर बदलाव पर GitHub Actions, और Langfuse में एजेंट के हर कदम का रिकॉर्ड",
      "होस्टिंग: Render (सर्वर) और Vercel (वेबसाइट), मुफ़्त प्लान पर",
    ],
    aiTitle: "AI की मदद से बना, इंसान ने जांचा",
    ai: "ScamSach एक AI असिस्टेंट (Claude) के साथ मिलकर बनाया गया। बिल्ड लॉग में लिखा है कि AI का इस्तेमाल कैसे हुआ और उसके काम को कहाँ-कहाँ जांचा या सुधारा गया।",
    linksTitle: "और पढ़ें",
    links: [
      ["सोर्स कोड और आर्किटेक्चर (GitHub, अंग्रेज़ी में)", README],
      ["बिल्ड लॉग: AI का इस्तेमाल और जांच (अंग्रेज़ी में)", BUILD_LOG],
    ],
    privacy: "ScamSach आपकी जानकारी कैसे संभालता है",
    disclaimer:
      "ScamSach एक मुफ़्त, गैर-व्यावसायिक प्रोजेक्ट है। इसका किसी बैंक, पुलिस या सरकारी संस्था से कोई संबंध नहीं है। इसके नतीजे सलाह हैं, गारंटी नहीं।",
    cta: "अभी कोई संदेश जांचें",
  },
};

export default function AboutPage() {
  const { lang } = useApp();
  const c = CONTENT[lang];
  return (
    <article className="page guide about">
      <h1>{c.title}</h1>
      <p className="intro">{c.intro}</p>

      <section>
        <h2>{c.whyTitle}</h2>
        {c.why.map((p) => (
          <p key={p}>{p}</p>
        ))}
      </section>

      <section>
        <h2>{c.whoTitle}</h2>
        <p>{c.who}</p>
      </section>

      <section>
        <h2>{c.howTitle}</h2>
        <ol className="how-steps">
          {c.steps.map(([h, d]) => (
            <li key={h}>
              <strong>{h}.</strong> {d}
            </li>
          ))}
        </ol>
      </section>

      <section>
        <h2>{c.stackTitle}</h2>
        <ul>
          {c.stack.map((s) => (
            <li key={s}>{s}</li>
          ))}
        </ul>
      </section>

      <section>
        <h2>{c.aiTitle}</h2>
        <p>{c.ai}</p>
      </section>

      <section>
        <h2>{c.linksTitle}</h2>
        <ul>
          {c.links.map(([label, href]) => (
            <li key={href}>
              <a href={href} target="_blank" rel="noopener noreferrer">
                {label}
              </a>
            </li>
          ))}
          <li>
            <Link href="/privacy">{c.privacy}</Link>
          </li>
        </ul>
      </section>

      <p className="muted">{c.disclaimer}</p>

      <Link href="/" className="btn btn-primary">
        {c.cta}
      </Link>
    </article>
  );
}
