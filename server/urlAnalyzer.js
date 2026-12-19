/** Offline URL structure checks. This module never performs network requests. */

import { isIP } from "node:net";
import { domainToASCII } from "node:url";

const URL_PATTERN = /\b(?:https?:\/\/|www\.)[^\s<>"{}|\\]+/gi;
const SHORTENER_HOSTS = new Set([
  "bit.ly",
  "cutt.ly",
  "goo.gl",
  "is.gd",
  "t.co",
  "tiny.cc",
  "tinyurl.com",
]);
const SUSPICIOUS_TLDS = [".click", ".gq", ".tk", ".top", ".work", ".xyz", ".zip"];

const URL_WARNING_TRANSLATIONS = {
  embedded_credentials: {
    gu: "URL માં વપરાશકર્તાની માહિતી સામેલ છે",
    bn: "URL-এ ব্যবহারকারীর তথ্য রয়েছে",
    mr: "URL मध्ये वापरकर्त्याची माहिती समाविष्ट आहे",
    te: "URLలో వినియోగదారు సమాచారం ఉంది",
    ta: "URL-இல் பயனர் தகவல் உள்ளது",
    ur: "URL میں صارف کی معلومات شامل ہیں",
    kn: "URL ನಲ್ಲಿ ಬಳಕೆದಾರರ ಮಾಹಿತಿ ಇದೆ",
    ml: "URL-ൽ ഉപയോക്തൃ വിവരങ്ങൾ ഉൾപ്പെട്ടിരിക്കുന്നു",
  },
  ip_address_host: {
    gu: "URL માં ડોમેનને બદલે સીધું IP સરનામું છે",
    bn: "URL-এ ডোমেইনের বদলে সরাসরি IP ঠিকানা রয়েছে",
    mr: "URL मध्ये डोमेनऐवजी थेट IP पत्ता आहे",
    te: "URLలో డొమైన్‌కు బదులుగా నేరుగా IP చిరునామా ఉంది",
    ta: "URL-இல் டொமைனுக்குப் பதிலாக நேரடி IP முகவரி உள்ளது",
    ur: "URL میں ڈومین کے بجائے براہ راست IP پتہ ہے",
    kn: "URL ನಲ್ಲಿ ಡೊಮೇನ್ ಬದಲು ನೇರ IP ವಿಳಾಸವಿದೆ",
    ml: "URL-ൽ ഡൊമെയ്‌നിന് പകരം നേരിട്ടുള്ള IP വിലാസമുണ്ട്",
  },
  punycode_host: {
    gu: "URL માં કોડ કરેલું આંતરરાષ્ટ્રીય ડોમેન છે",
    bn: "URL-এ এনকোড করা আন্তর্জাতিক ডোমেইন রয়েছে",
    mr: "URL मध्ये कोड केलेले आंतरराष्ट्रीय डोमेन आहे",
    te: "URLలో ఎన్‌కోడ్ చేసిన అంతర్జాతీయ డొమైన్ ఉంది",
    ta: "URL-இல் குறியாக்கம் செய்யப்பட்ட சர்வதேச டொமைன் உள்ளது",
    ur: "URL میں کوڈ کیا ہوا بین الاقوامی ڈومین ہے",
    kn: "URL ನಲ್ಲಿ ಎನ್‌ಕೋಡ್ ಮಾಡಿದ ಅಂತರರಾಷ್ಟ್ರೀಯ ಡೊಮೇನ್ ಇದೆ",
    ml: "URL-ൽ എൻകോഡ് ചെയ്ത അന്താരാഷ്ട്ര ഡൊമെയ്ൻ ഉണ്ട്",
  },
  no_https: {
    gu: "URL HTTPS નો ઉપયોગ કરતું નથી",
    bn: "URL-এ HTTPS ব্যবহার করা হয়নি",
    mr: "URL HTTPS वापरत नाही",
    te: "URL HTTPS ఉపయోగించడం లేదు",
    ta: "URL HTTPS-ஐப் பயன்படுத்தவில்லை",
    ur: "URL HTTPS استعمال نہیں کرتا",
    kn: "URL HTTPS ಬಳಸುವುದಿಲ್ಲ",
    ml: "URL HTTPS ഉപയോഗിക്കുന്നില്ല",
  },
  shortened_url: {
    gu: "URL જાહેર લિંક ટૂંકી કરવાની સેવા વાપરે છે",
    bn: "URL-এ একটি সর্বজনীন লিংক-সংক্ষিপ্তকরণ পরিষেবা রয়েছে",
    mr: "URL सार्वजनिक लिंक लहान करणारी सेवा वापरते",
    te: "URL పబ్లిక్ లింక్-షార్ట్‌నింగ్ సేవను ఉపయోగిస్తోంది",
    ta: "URL பொது இணைப்பு சுருக்கச் சேவையைப் பயன்படுத்துகிறது",
    ur: "URL عوامی لنک مختصر کرنے والی سروس استعمال کرتا ہے",
    kn: "URL ಸಾರ್ವಜನಿಕ ಲಿಂಕ್ ಸಂಕ್ಷಿಪ್ತ ಸೇವೆಯನ್ನು ಬಳಸುತ್ತದೆ",
    ml: "URL ഒരു പൊതു ലിങ്ക് ചുരുക്കൽ സേവനം ഉപയോഗിക്കുന്നു",
  },
  lookalike_brand_domain: {
    gu: "પરિચિત બ્રાન્ડનું નામ તેના મુખ્ય ડોમેનની બહાર દેખાય છે",
    bn: "পরিচিত ব্র্যান্ডের নামটি তার মূল ডোমেইনের বাইরে রয়েছে",
    mr: "परिचित ब्रँडचे नाव त्याच्या मुख्य डोमेनच्या बाहेर दिसते",
    te: "పరిచిత బ్రాండ్ పేరు దాని ప్రధాన డొమైన్ వెలుపల కనిపిస్తోంది",
    ta: "அறிமுகமான பிராண்டின் பெயர் அதன் முதன்மை டொமைனுக்கு வெளியே உள்ளது",
    ur: "معروف برانڈ کا نام اس کے مرکزی ڈومین سے باہر دکھائی دیتا ہے",
    kn: "ಪರಿಚಿತ ಬ್ರ್ಯಾಂಡ್ ಹೆಸರು ಅದರ ಮುಖ್ಯ ಡೊಮೇನ್‌ನ ಹೊರಗೆ ಕಾಣುತ್ತದೆ",
    ml: "പരിചിതമായ ബ്രാൻഡിന്റെ പേര് അതിന്റെ പ്രധാന ഡൊമെയ്‌നിന് പുറത്താണ്",
  },
  uncommon_tld: {
    gu: "URL ઓછા પ્રચલિત ટોચ-સ્તરના ડોમેનનો ઉપયોગ કરે છે",
    bn: "URL-এ কম প্রচলিত শীর্ষ-স্তরের ডোমেইন ব্যবহার করা হয়েছে",
    mr: "URL कमी प्रचलित शीर्ष-स्तरीय डोमेन वापरते",
    te: "URL తక్కువగా ఉపయోగించే టాప్-లెవల్ డొమైన్‌ను ఉపయోగిస్తోంది",
    ta: "URL குறைவாகப் பயன்படுத்தப்படும் உயர்நிலை டொமைனைப் பயன்படுத்துகிறது",
    ur: "URL کم عام اعلیٰ سطحی ڈومین استعمال کرتا ہے",
    kn: "URL ಅಪರೂಪದ ಉನ್ನತ-ಮಟ್ಟದ ಡೊಮೇನ್ ಬಳಸುತ್ತದೆ",
    ml: "URL അപൂർവമായി ഉപയോഗിക്കുന്ന ടോപ്പ്-ലെവൽ ഡൊമെയ്ൻ ഉപയോഗിക്കുന്നു",
  },
  credential_path: {
    gu: "URL પાથમાં સાઇન-ઇન અથવા ચકાસણીનો શબ્દ છે",
    bn: "URL পাথে সাইন-ইন বা যাচাইয়ের শব্দ রয়েছে",
    mr: "URL पथामध्ये साइन-इन किंवा पडताळणीचा शब्द आहे",
    te: "URL మార్గంలో సైన్-ఇన్ లేదా ధృవీకరణ పదం ఉంది",
    ta: "URL பாதையில் உள்நுழைவு அல்லது சரிபார்ப்பு சொல் உள்ளது",
    ur: "URL کے راستے میں سائن اِن یا تصدیق کا لفظ ہے",
    kn: "URL ಮಾರ್ಗದಲ್ಲಿ ಸೈನ್-ಇನ್ ಅಥವಾ ಪರಿಶೀಲನೆ ಪದವಿದೆ",
    ml: "URL പാതയിൽ സൈൻ-ഇൻ അല്ലെങ്കിൽ സ്ഥിരീകരണ പദമുണ്ട്",
  },
  redirect_parameter: {
    gu: "URL માં રીડાયરેક્ટ પ્રકારનો પેરામીટર છે",
    bn: "URL-এ রিডাইরেক্ট ধরনের প্যারামিটার রয়েছে",
    mr: "URL मध्ये रीडायरेक्ट प्रकारचा पॅरामीटर आहे",
    te: "URLలో రీడైరెక్ట్-రకం పరామితి ఉంది",
    ta: "URL-இல் திசைமாற்றம் செய்யும் அளவுரு உள்ளது",
    ur: "URL میں ری ڈائریکٹ قسم کا پیرامیٹر ہے",
    kn: "URL ನಲ್ಲಿ ಮರುನಿರ್ದೇಶನದ ಪ್ಯಾರಾಮೀಟರ್ ಇದೆ",
    ml: "URL-ൽ റീഡയറക്ട് തരത്തിലുള്ള പാരാമീറ്റർ ഉണ്ട്",
  },
  many_subdomains: {
    gu: "URL માં ઘણા સબડોમેન સ્તરો છે",
    bn: "URL-এ একাধিক সাবডোমেইন স্তর রয়েছে",
    mr: "URL मध्ये अनेक सबडोमेन स्तर आहेत",
    te: "URLలో అనేక సబ్‌డొమైన్ స్థాయిలు ఉన్నాయి",
    ta: "URL-இல் பல துணை-டொமைன் நிலைகள் உள்ளன",
    ur: "URL میں کئی ذیلی ڈومین سطحیں ہیں",
    kn: "URL ನಲ್ಲಿ ಹಲವು ಉಪ-ಡೊಮೇನ್ ಹಂತಗಳಿವೆ",
    ml: "URL-ൽ നിരവധി സബ്‌ഡൊമെയ്ൻ നിലകളുണ്ട്",
  },
};

const BRAND_WORDS = ["amazon", "apple", "google", "microsoft", "netflix", "paypal"];
const RISKY_PATH_WORDS = ["confirm", "login", "password", "recover", "signin", "verify"];
const RISKY_QUERY_NAMES = new Set([
  "continue",
  "next",
  "redirect",
  "redirect_url",
  "return",
  "target",
  "url",
]);

export function extractUrls(text) {
  const matches = text.match(URL_PATTERN) || [];
  return matches.map((match) => match.replace(/[.,!?;:)\]}]+$/, "")).slice(0, 10);
}

function warning(code, points, severity, english, hindi, language) {
  const translated = URL_WARNING_TRANSLATIONS[code]?.[language];
  return {
    code,
    severity,
    message: translated || (language === "hi" ? hindi : english),
    points,
  };
}

export function inspectUrl(value, language = "en") {
  if (value !== value.trim()) {
    throw new Error("URL must not include surrounding whitespace.");
  }
  const raw = value.replace(/[.,!?;:)\]}]+$/, "");
  if (!raw || /[\s\u0000-\u001f]/.test(raw)) {
    throw new Error("URL is empty or contains whitespace/control characters.");
  }

  let candidate = raw;
  if (candidate.toLowerCase().startsWith("www.")) {
    candidate = "http://" + candidate;
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error("URL must use http or https and include a host.");
  }

  const scheme = parsed.protocol.replace(":", "").toLowerCase();
  const rawHost = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  const unbracketedHost = rawHost.startsWith("[") && rawHost.endsWith("]")
    ? rawHost.slice(1, -1)
    : rawHost;

  if ((scheme !== "http" && scheme !== "https") || !parsed.host || !unbracketedHost) {
    throw new Error("URL must use http or https and include a host.");
  }

  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new Error("URL port is outside the valid range.");
    }
  }

  const asciiHost = domainToASCII(unbracketedHost) || unbracketedHost;

  const signals = [];
  if (parsed.username !== "" || parsed.password !== "" || candidate.includes("@") && parsed.href.split("/")[2]?.includes("@")) {
    signals.push(
      warning(
        "embedded_credentials",
        35,
        "HIGH",
        "URL contains embedded user information",
        "URL में उपयोगकर्ता की जानकारी शामिल है",
        language
      )
    );
  }

  if (isIP(unbracketedHost) !== 0) {
    signals.push(
      warning(
        "ip_address_host",
        32,
        "HIGH",
        "URL uses a direct IP address as its host",
        "URL में डोमेन के बजाय सीधा IP पता है",
        language
      )
    );
  }

  if (asciiHost.includes("xn--")) {
    signals.push(
      warning(
        "punycode_host",
        30,
        "HIGH",
        "URL uses an encoded internationalized domain",
        "URL में एन्कोड किया हुआ अंतरराष्ट्रीय डोमेन है",
        language
      )
    );
  }

  if (scheme !== "https") {
    signals.push(
      warning(
        "no_https",
        15,
        "MEDIUM",
        "URL does not use HTTPS",
        "URL HTTPS का उपयोग नहीं करता",
        language
      )
    );
  }

  if (SHORTENER_HOSTS.has(unbracketedHost)) {
    signals.push(
      warning(
        "shortened_url",
        20,
        "MEDIUM",
        "URL uses a public link-shortening service",
        "URL सार्वजनिक लिंक छोटा करने वाली सेवा का उपयोग करता है",
        language
      )
    );
  }

  const labels = unbracketedHost.split(".");
  const registeredLabel = labels.length >= 2 ? labels[labels.length - 2] : unbracketedHost;
  if (
    BRAND_WORDS.some(
      (brand) => unbracketedHost.includes(brand) && !registeredLabel.includes(brand)
    )
  ) {
    signals.push(
      warning(
        "lookalike_brand_domain",
        35,
        "HIGH",
        "A familiar brand name appears outside its main domain",
        "परिचित ब्रांड का नाम उसके मुख्य डोमेन के बाहर दिखाई देता है",
        language
      )
    );
  }

  if (SUSPICIOUS_TLDS.some((tld) => unbracketedHost.endsWith(tld))) {
    signals.push(
      warning(
        "uncommon_tld",
        14,
        "MEDIUM",
        "URL uses a less common top-level domain",
        "URL कम प्रचलित शीर्ष-स्तरीय डोमेन का उपयोग करता है",
        language
      )
    );
  }

  const path = parsed.pathname.toLowerCase();
  if (RISKY_PATH_WORDS.some((word) => path.includes(word))) {
    signals.push(
      warning(
        "credential_path",
        18,
        "MEDIUM",
        "URL path contains a sign-in or verification term",
        "URL पथ में साइन-इन या सत्यापन शब्द है",
        language
      )
    );
  }

  let hasRedirectParam = false;
  for (const [name] of parsed.searchParams.entries()) {
    if (RISKY_QUERY_NAMES.has(name.toLowerCase())) {
      hasRedirectParam = true;
      break;
    }
  }
  if (hasRedirectParam) {
    signals.push(
      warning(
        "redirect_parameter",
        20,
        "MEDIUM",
        "URL contains a redirect-style parameter",
        "URL में रीडायरेक्ट करने वाला पैरामीटर है",
        language
      )
    );
  }

  if (labels.length >= 5) {
    signals.push(
      warning(
        "many_subdomains",
        14,
        "LOW",
        "URL contains several subdomain levels",
        "URL में कई सबडोमेन स्तर हैं",
        language
      )
    );
  }

  if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
    signals.push(
      warning(
        "unusual_port",
        15,
        "MEDIUM",
        "URL specifies a non-standard network port",
        "URL में असामान्य पोर्ट नंबर है",
        language
      )
    );
  }

  if (/%25|%40|%2f|%5c/i.test(raw)) {
    signals.push(
      warning(
        "url_obfuscation",
        22,
        "MEDIUM",
        "URL contains encoded characters commonly used to obscure destinations",
        "URL में गंतव्य छिपाने के लिए उपयोग होने वाले एन्कोडेड अक्षर हैं",
        language
      )
    );
  }

  const score = Math.min(
    100,
    signals.reduce((sum, signal) => sum + signal.points, 0)
  );
  return { score, signals };
}
