/** Explainable scam-indicator analysis for the ten supported Indian languages. */

import { localizedAssessment } from "./riskScoring.js";
import { localizedText } from "./languages.js";
import { extractUrls, inspectUrl } from "./urlAnalyzer.js";
import { normalizeText } from "./nlpService.js";
import { AIProviderError } from "./aiProviders.js";

const RULES = [
  [
    "high_pressure",
    /\b(?:urgent|immediately|act now|right away|final warning|within\s+\d+\s+hours?|account(?: is| will be)?\s+(?:locked|suspended|closed))\b|तुरंत|तत्काल|अभी कार्यवाही|आज ही|जल्दी करें|खाता\s*(?:बंद|लॉक|निलंबित)|તાત્કાલિક|હમણાં જ|અત્યારે જ|ખાતું\s*(?:બંધ|લોક)|জরুরি|এখনই|অ্যাকাউন্ট\s*(?:বন্ধ|লক)|तात्काळ|लगेच|आत्ताच|खाते\s*(?:बंद|लॉक)|అత్యవసరం|వెంటనే|ఇప్పుడే|ఖాతా\s*(?:మూసివేయబడింది|నిలిపివేయబడింది)|அவசரம்|உடனே|இப்போதே|கணக்கு\s*(?:முடக்கப்பட்டது|நிறுத்தப்பட்டது)|فوری|فوراً|ابھی|اکاؤنٹ\s*(?:بند|لاک)|ತುರ್ತು|ತಕ್ಷಣ|ಈಗಲೇ|ಖಾತೆ\s*(?:ಮುಚ್ಚಲಾಗಿದೆ|ನಿಲ್ಲಿಸಲಾಗಿದೆ)|അടിയന്തിരം|ഉടൻ|ഇപ്പോൾ തന്നെ|അക്കൗണ്ട്\s*(?:അടച്ചു|തടഞ്ഞു)/i,
    18,
    "MEDIUM",
  ],
  [
    "credential_request",
    /\b(?:otp|one[- ]time (?:password|code)|password|passcode|pin|cvv|security code|card details|bank details)\b|ओटीपी|ओटिपी|वन टाइम पासवर्ड|पासवर्ड|पिन|गोपनीय कोड|સુરક્ષા કોડ|પાસવર્ડ|પિન|ઓટીપી|ওটিপি|পাসওয়ার্ড|পিন|पासवर्ड|पिन|ఓటీపీ|పాస్‌వర్డ్|పిన్|ஒடிபி|கடவுச்சொல்|பின் குறியீடு|او ٹی پی|پاس ورڈ|پن|ಒಟಿಪಿ|ಪಾಸ್‌ವರ್ಡ್|ಪಿನ್|ഒടിപി|പാസ്‌വേഡ്|പിൻ/i,
    30,
    "HIGH",
  ],
  [
    "payment_request",
    /\b(?:send (?:money|payment|crypto)|pay (?:the |a |an )?(?:fee|tax|customs)|transfer (?:money|funds)|verification fee|gift card|wire transfer)\b|पैसे भेजें|राशि भेजें|भुगतान करें|शुल्क जमा करें|फीस जमा करें|धनराशि ट्रांसफर|પૈસા મોકલો|ફી ભરો|ચુકવણી કરો|টাকা পাঠান|ফি জমা দিন|পেমেন্ট করুন|पैसे पाठवा|शुल्क भरा|रक्कम पाठवा|డబ్బు పంపండి|ఫీజు చెల్లించండి|చెల్లింపు చేయండి|பணம் அனுப்பு|கட்டணம் செலுத்து|ادائیگی کریں|پیسے بھیجیں|فیس ادا کریں|ಹಣ ಕಳುಹಿಸಿ|ಶುಲ್ಕ ಪಾವತಿಸಿ|ಪಾವತಿ ಮಾಡಿ|പണം അയയ്ക്കുക|ഫീസ് അടയ്ക്കുക|പണം നൽകുക/i,
    22,
    "MEDIUM",
  ],
  [
    "impersonation",
    /\b(?:bank|government|tax office|police|delivery|support)\b.{0,55}\b(?:verify|confirm|unlock|restore|suspend|account)\b|\b(?:verify|confirm|unlock|restore|suspend)\b.{0,55}\b(?:bank|government|tax office|account|parcel|delivery)\b|(?=.*(?:बैंक|सरकार|आयकर विभाग|पुलिस|डिलीवरी|खाता))(?=.*(?:सत्यापन|पुष्टि|अनलॉक|बंद|लॉक|जमा))|(?=.*(?:બૅંક|સરકાર|પોલીસ|ખાતું|ડિલિવરી))(?=.*(?:ચકાસો|પુષ્ટિ|બંધ|લોક|જમા))|(?=.*(?:ব্যাংক|সরকার|পুলিশ|অ্যাকাউন্ট|ডেলিভারি))(?=.*(?:যাচাই|নিশ্চিত|বন্ধ|লক|জমা))|(?=.*(?:बँक|सरकार|पोलीस|खाते|वितरण))(?=.*(?:तपासा|पुष्टी|बंद|लॉक|जमा))|(?=.*(?:బ్యాంకు|ప్రభుత్వం|పోలీసు|ఖాతా|డెలివరీ))(?=.*(?:ధృవీకరించ|నిర్ధారించ|మూసివేయ|నిలిపి|చెల్లించ))|(?=.*(?:வங்கி|அரசு|காவல்|கணக்கு|விநியோகம்))(?=.*(?:சரிபார்க்க|உறுதிப்படுத்த|முடக்க|நிறுத்த|செலுத்த))|(?=.*(?:بینک|حکومت|پولیس|اکاؤنٹ|ترسیل))(?=.*(?:تصدیق|بند|لاک|جمع|ادا))|(?=.*(?:ಬ್ಯಾಂಕ್|ಸರ್ಕಾರ|ಪೊಲೀಸ್|ಖಾತೆ|ವಿತರಣೆ))(?=.*(?:ಪರಿಶೀಲಿಸಿ|ದೃಢೀಕರಿಸಿ|ಮುಚ್ಚಿ|ನಿಲ್ಲಿಸಿ|ಪಾವತಿಸಿ))|(?=.*(?:ബാങ്ക്|സർക്കാർ|പോലീസ്|അക്കൗണ്ട്|വിതരണം))(?=.*(?:സ്ഥിരീകരി|പരിശോധി|അടച്ചു|തടഞ്ഞു|അടയ്ക്കുക))/i,
    20,
    "MEDIUM",
  ],
  [
    "unexpected_prize",
    /\b(?:you (?:have )?won|winner|lottery|prize|reward|claim your (?:prize|reward|cash))\b|आपने.{0,20}जीता|इनाम|लॉटरी|पुरस्कार|विजेता|ઇનામ|લોટરી|વિજેતા|পুরস্কার|লটারি|বিজয়ী|बक्षीस|लॉटरी|विजेता|బహుమతి|లాటరీ|విజేత|பரிசு|லாட்டரி|வெற்றியாளர்|انعام|لاٹری|فاتح|ಬಹುಮಾನ|ಲಾಟರಿ|ವಿಜೇತ|സമ്മാനം|ലോട്ടറി|വിജയി/i,
    22,
    "MEDIUM",
  ],
  [
    "social_engineering",
    /\b(?:keep (?:this )?confidential|do not tell anyone|don't tell anyone|act alone|bypass the normal process)\b|किसी को न बताएं|गोपनीय रखें|किसी से साझा न करें|કોઈને કહેશો નહીં|ગુપ્ત રાખો|কাউকে বলবেন না|গোপন রাখুন|कुणालाही सांगू नका|गुप्त ठेवा|ఎవరికీ చెప్పకండి|రహస్యంగా ఉంచండి|யாரிடமும் சொல்லாதீர்கள்|ரகசியமாக வையுங்கள்|کسی کو نہ بتائیں|خفیہ رکھیں|ಯಾರಿಗೂ ಹೇಳಬೇಡಿ|ಗೌಪ್ಯವಾಗಿಡಿ|ആരോടും പറയരുത്|രഹസ്യമായി സൂക്ഷിക്കുക/i,
    20,
    "MEDIUM",
  ],
];

const SIGNAL_MESSAGES = {
  high_pressure: {
    en: "Uses urgent or threatening language",
    hi: "तत्काल या धमकी भरी भाषा का उपयोग करता है",
    gu: "તાત્કાલિક અથવા ધમકીભરી ભાષાનો ઉપયોગ કરે છે",
    bn: "জরুরি বা হুমকিমূলক ভাষা ব্যবহার করে",
    mr: "तातडीची किंवा धमकीची भाषा वापरते",
    te: "అత్యవసర లేదా బెదిరింపు భాషను ఉపయోగిస్తుంది",
    ta: "அவசர அல்லது அச்சுறுத்தும் மொழியைப் பயன்படுத்துகிறது",
    ur: "فوری یا دھمکی آمیز زبان استعمال کرتا ہے",
    kn: "ತುರ್ತು ಅಥವಾ ಬೆದರಿಕೆಯ ಭಾಷೆಯನ್ನು ಬಳಸುತ್ತದೆ",
    ml: "അടിയന്തരമോ ഭീഷണിപ്പെടുത്തുന്നതോ ആയ ഭാഷ ഉപയോഗിക്കുന്നു",
  },
  credential_request: {
    en: "Requests a one-time code, password, or sensitive information",
    hi: "OTP, पासवर्ड या संवेदनशील जानकारी मांगता है",
    gu: "OTP, પાસવર્ડ અથવા સંવેદનશીલ માહિતી માંગે છે",
    bn: "OTP, পাসওয়ার্ড বা সংবেদনশীল তথ্য চায়",
    mr: "OTP, पासवर्ड किंवा संवेदनशील माहिती मागते",
    te: "OTP, పాస్‌వర్డ్ లేదా సున్నితమైన సమాచారాన్ని అడుగుతుంది",
    ta: "OTP, கடவுச்சொல் அல்லது முக்கியமான தகவலைக் கேட்கிறது",
    ur: "OTP، پاس ورڈ یا حساس معلومات مانگتا ہے",
    kn: "OTP, ಪಾಸ್‌ವರ್ಡ್ ಅಥವಾ ಸೂಕ್ಷ್ಮ ಮಾಹಿತಿಯನ್ನು ಕೇಳುತ್ತದೆ",
    ml: "OTP, പാസ്‌വേഡ് അല്ലെങ്കിൽ രഹസ്യവിവരങ്ങൾ ആവശ്യപ്പെടുന്നു",
  },
  payment_request: {
    en: "Requests an unexpected payment or transfer",
    hi: "अनपेक्षित भुगतान या धन हस्तांतरण मांगता है",
    gu: "અનપેક્ષિત ચુકવણી અથવા નાણાં ટ્રાન્સફર માંગે છે",
    bn: "অপ্রত্যাশিত পেমেন্ট বা টাকা পাঠাতে বলে",
    mr: "अनपेक्षित पेमेंट किंवा पैसे पाठवण्यास सांगते",
    te: "అనూహ్య చెల్లింపు లేదా నగదు బదిలీని కోరుతుంది",
    ta: "எதிர்பாராத கட்டணம் அல்லது பணப் பரிமாற்றத்தைக் கோருகிறது",
    ur: "غیر متوقع ادائیگی یا رقم کی منتقلی مانگتا ہے",
    kn: "ಅನಿರೀಕ್ಷಿತ ಪಾವತಿ ಅಥವಾ ಹಣ ವರ್ಗಾವಣೆಯನ್ನು ಕೇಳುತ್ತದೆ",
    ml: "അപ്രതീക്ഷിത പേയ്‌മെന്റോ പണമിടപാടോ ആവശ്യപ്പെടുന്നു",
  },
  impersonation: {
    en: "May impersonate a bank, government office, or delivery service",
    hi: "बैंक, सरकारी विभाग या डिलीवरी सेवा का रूप धर सकता है",
    gu: "બૅંક, સરકારી કચેરી અથવા ડિલિવરી સેવાનો ઢોંગ હોઈ શકે છે",
    bn: "ব্যাংক, সরকারি দপ্তর বা ডেলিভারি পরিষেবার ছদ্মবেশ হতে পারে",
    mr: "बँक, सरकारी कार्यालय किंवा वितरण सेवेचे सोंग असू शकते",
    te: "బ్యాంకు, ప్రభుత్వ కార్యాలయం లేదా డెలివరీ సేవగా నటించి ఉండవచ్చు",
    ta: "வங்கி, அரசு அலுவலகம் அல்லது விநியோகச் சேவையாக ஆள்மாறாட்டம் செய்திருக்கலாம்",
    ur: "بینک، سرکاری دفتر یا ترسیلی خدمت کا روپ دھار سکتا ہے",
    kn: "ಬ್ಯಾಂಕ್, ಸರ್ಕಾರಿ ಕಚೇರಿ ಅಥವಾ ವಿತರಣಾ ಸೇವೆಯಂತೆ ನಟಿಸಿರಬಹುದು",
    ml: "ബാങ്ക്, സർക്കാർ ഓഫീസ് അല്ലെങ്കിൽ ഡെലിവറി സേവനമായി നടിച്ചിരിക്കാം",
  },
  unexpected_prize: {
    en: "Mentions an unexpected prize, lottery, or reward",
    hi: "अनपेक्षित इनाम, लॉटरी या पुरस्कार का उल्लेख करता है",
    gu: "અનપેક્ષિત ઇનામ, લોટરી અથવા પુરસ્કારનો ઉલ્લેખ કરે છે",
    bn: "অপ্রত্যাশিত পুরস্কার বা লটারির কথা বলে",
    mr: "अनपेक्षित बक्षीस, लॉटरी किंवा पुरस्काराचा उल्लेख करते",
    te: "అనూహ్య బహుమతి లేదా లాటరీని ప్రస్తావిస్తుంది",
    ta: "எதிர்பாராத பரிசு அல்லது லாட்டரியைக் குறிப்பிடுகிறது",
    ur: "غیر متوقع انعام یا لاٹری کا ذکر کرتا ہے",
    kn: "ಅನಿರೀಕ್ಷಿತ ಬಹುಮಾನ ಅಥವಾ ಲಾಟರಿಯನ್ನು ಉಲ್ಲೇಖಿಸುತ್ತದೆ",
    ml: "പ്രതീക്ഷിക്കാത്ത സമ്മാനമോ ലോട്ടറിയോ പരാമർശിക്കുന്നു",
  },
  social_engineering: {
    en: "Uses secrecy or isolation to pressure the recipient",
    hi: "गोपनीयता या अलगाव के जरिए दबाव बनाता है",
    gu: "ગુપ્તતા અથવા અલગાવ દ્વારા દબાણ કરે છે",
    bn: "গোপনীয়তা বা বিচ্ছিন্নতার মাধ্যমে চাপ দেয়",
    mr: "गुप्तता किंवा एकटेपणाद्वारे दबाव आणते",
    te: "రహస్యంగా ఉంచమని లేదా ఒంటరిగా వ్యవహరించమని ఒత్తిడి చేస్తుంది",
    ta: "ரகசியம் அல்லது தனிமைப்படுத்தல் மூலம் அழுத்தம் கொடுக்கிறது",
    ur: "رازداری یا تنہائی کے ذریعے دباؤ ڈالتا ہے",
    kn: "ಗೌಪ್ಯತೆ ಅಥವಾ ಪ್ರತ್ಯೇಕತೆಯ ಮೂಲಕ ಒತ್ತಡ ಹೇರುತ್ತದೆ",
    ml: "രഹസ്യമായിരിക്കാനോ ഒറ്റയ്ക്ക് പ്രവർത്തിക്കാനോ സമ്മർദ്ദം ചെലുത്തുന്നു",
  },
};

const NO_SUSPICIOUS_LINK = {
  en: "The message contains a structurally suspicious link",
  hi: "संदेश में संदिग्ध लिंक की संरचना मिली",
  gu: "સંદેશમાં શંકાસ્પદ લિંકની રચના મળી",
  bn: "বার্তায় সন্দেহজনক লিংকের গঠন পাওয়া গেছে",
  mr: "संदेशात संशयास्पद लिंकची रचना आढळली",
  te: "సందేశంలో అనుమానాస్పద లింక్ నిర్మాణం ఉంది",
  ta: "செய்தியில் சந்தேகத்திற்குரிய இணைப்பு அமைப்பு உள்ளது",
  ur: "پیغام میں مشکوک لنک کی ساخت موجود ہے",
  kn: "ಸಂದೇಶದಲ್ಲಿ ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್ ರಚನೆ ಇದೆ",
  ml: "സന്ദേശത്തിൽ സംശയകരമായ ലിങ്ക് ഘടനയുണ്ട്",
};

const NO_MESSAGE_RISK = {
  en: "No high-risk indicators were detected.",
  hi: "उच्च जोखिम के संकेत नहीं मिले।",
  gu: "ઊંચા જોખમના સંકેતો મળ્યા નથી.",
  bn: "উচ্চ ঝুঁকির কোনো লক্ষণ পাওয়া যায়নি।",
  mr: "उच्च जोखमीची चिन्हे आढळली नाहीत.",
  te: "అధిక ప్రమాద సూచనలు కనిపించలేదు.",
  ta: "அதிக ஆபத்து அறிகுறிகள் எதுவும் கண்டறியப்படவில்லை.",
  ur: "زیادہ خطرے کی کوئی علامت نہیں ملی۔",
  kn: "ಹೆಚ್ಚಿನ ಅಪಾಯದ ಸೂಚನೆಗಳು ಕಂಡುಬಂದಿಲ್ಲ.",
  ml: "ഉയർന്ന അപകടസൂചനകളൊന്നും കണ്ടെത്തിയില്ല.",
};

const FALLBACK_NOTES = {
  en: "AI analysis was unavailable; this result uses the local detection rules.",
  hi: "AI विश्लेषण उपलब्ध नहीं था; यह परिणाम स्थानीय पहचान नियमों पर आधारित है।",
  gu: "AI વિશ્લેષણ ઉપલબ્ધ ન હતું; આ પરિણામ સ્થાનિક ઓળખ નિયમો પર આધારિત છે.",
  bn: "AI বিশ্লেষণ পাওয়া যায়নি; এই ফল স্থানীয় শনাক্তকরণ নিয়মের ভিত্তিতে তৈরি।",
  mr: "AI विश्लेषण उपलब्ध नव्हते; हा निकाल स्थानिक तपासणी नियमांवर आधारित आहे.",
  te: "AI విశ్లేషణ అందుబాటులో లేదు; ఈ ఫలితం స్థానిక గుర్తింపు నియమాలపై ఆధారపడింది.",
  ta: "AI பகுப்பாய்வு கிடைக்கவில்லை; இந்த முடிவு உள்ளூர் கண்டறிதல் விதிகளைப் பயன்படுத்துகிறது.",
  ur: "AI تجزیہ دستیاب نہیں تھا؛ یہ نتیجہ مقامی جانچ کے اصولوں پر مبنی ہے۔",
  kn: "AI ವಿಶ್ಲೇಷಣೆ ಲಭ್ಯವಿರಲಿಲ್ಲ; ಈ ಫಲಿತಾಂಶ ಸ್ಥಳೀಯ ಪತ್ತೆ ನಿಯಮಗಳನ್ನು ಬಳಸುತ್ತದೆ.",
  ml: "AI വിശകലനം ലഭ്യമല്ലായിരുന്നു; ഈ ഫലം പ്രാദേശിക കണ്ടെത്തൽ നിയമങ്ങൾ ഉപയോഗിക്കുന്നു.",
};

const CREDIT_FALLBACK_NOTES = {
  en: "Live AI is unavailable because the provider account has no API credits; this result uses local detection. Add provider credits before expecting AI-assisted analysis.",
  hi: "प्रदाता खाते में API क्रेडिट न होने से लाइव AI उपलब्ध नहीं है; यह परिणाम स्थानीय पहचान पर आधारित है। AI-सहायित विश्लेषण के लिए प्रदाता खाते में क्रेडिट जोड़ें।",
  gu: "પ્રદાતા ખાતામાં API ક્રેડિટ ન હોવાથી લાઇવ AI ઉપલબ્ધ નથી; આ પરિણામ સ્થાનિક તપાસ પર આધારિત છે. AI સહાયિત વિશ્લેષણ માટે પ્રદાતા ખાતામાં ક્રેડિટ ઉમેરો.",
  bn: "প্রদানকারীর অ্যাকাউন্টে API ক্রেডিট না থাকায় লাইভ AI উপলভ্য নয়; এই ফল স্থানীয় শনাক্তকরণের ভিত্তিতে তৈরি। AI-সহায়িত বিশ্লেষণের জন্য প্রদানকারীর অ্যাকাউন্টে ক্রেডিট যোগ করুন।",
  mr: "प्रदाता खात्यात API क्रेडिट नसल्यामुळे लाइव्ह AI उपलब्ध नाही; हा निकाल स्थानिक तपासणीवर आधारित आहे. AI-सहाय्यित विश्लेषणासाठी प्रदात्याच्या खात्यात क्रेडिट जोडा.",
  te: "ప్రొవైడర్ ఖాతాలో API క్రెడిట్‌లు లేనందున ప్రత్యక్ష AI అందుబాటులో లేదు; ఈ ఫలితం స్థానిక తనిఖీపై ఆధారపడి ఉంటుంది. AI సహాయక విశ్లేషణ కోసం ప్రొవైడర్ ఖాతాలో క్రెడిట్‌లు జోడించండి.",
  ta: "வழங்குநர் கணக்கில் API கிரெடிட்கள் இல்லாததால் நேரடி AI கிடைக்கவில்லை; இந்த முடிவு உள்ளூர் கண்டறிதலைப் பயன்படுத்துகிறது. AI உதவியுடன் பகுப்பாய்வு பெற வழங்குநர் கணக்கில் கிரெடிட்களைச் சேர்க்கவும்.",
  ur: "فراہم کنندہ کے اکاؤنٹ میں API کریڈٹس نہیں ہیں، اس لیے لائیو AI دستیاب نہیں؛ یہ نتیجہ مقامی جانچ پر مبنی ہے۔ AI معاون تجزیے کے لیے فراہم کنندہ کے اکاؤنٹ میں کریڈٹس شامل کریں۔",
  kn: "ಪೂರೈಕೆದಾರರ ಖಾತೆಯಲ್ಲಿ API ಕ್ರೆಡಿಟ್‌ಗಳಿಲ್ಲದ ಕಾರಣ ಲೈವ್ AI ಲಭ್ಯವಿಲ್ಲ; ಈ ಫಲಿತಾಂಶ ಸ್ಥಳೀಯ ಪರಿಶೀಲನೆಯನ್ನು ಬಳಸುತ್ತದೆ. AI ಸಹಾಯದ ವಿಶ್ಲೇಷಣೆಗೆ ಪೂರೈಕೆದಾರರ ಖಾತೆಗೆ ಕ್ರೆಡಿಟ್ ಸೇರಿಸಿ.",
  ml: "ദാതാവിന്റെ അക്കൗണ്ടിൽ API ക്രെഡിറ്റുകൾ ഇല്ലാത്തതിനാൽ ലൈവ് AI ലഭ്യമല്ല; ഈ ഫലം പ്രാദേശിക പരിശോധനയാണ് ഉപയോഗിക്കുന്നത്. AI സഹായത്തോടെയുള്ള വിശകലനത്തിന് ദാതാവിന്റെ അക്കൗണ്ടിൽ ക്രെഡിറ്റുകൾ ചേർക്കുക.",
};

const LOCAL_SCORE_NOTES = {
  en: "Local checks raised the score above the AI assessment; review the listed indicators and recommendations.",
  hi: "स्थानीय जाँच ने AI आकलन से अधिक स्कोर दिया; सूचीबद्ध संकेतों और सुझावों की समीक्षा करें।",
  gu: "સ્થાનિક તપાસે AI મૂલ્યાંકન કરતાં ઊંચો સ્કોર આપ્યો; સંકેતો અને સૂચનોની સમીક્ષા કરો.",
  bn: "স্থানীয় যাচাই AI মূল্যায়নের চেয়ে বেশি স্কোর দিয়েছে; লক্ষণ ও পরামর্শ পর্যালোচনা করুন।",
  mr: "स्थानिक तपासणीने AI पेक्षा जास्त गुण दिले; चिन्हे आणि शिफारसी तपासा.",
  te: "స్థానిక తనిఖీలు AI అంచనాకంటే ఎక్కువ స్కోర్ ఇచ్చాయి; సూచనలు మరియు సిఫార్సులను సమీక్షించండి.",
  ta: "உள்ளூர் சரிபார்ப்புகள் AI மதிப்பீட்டை விட அதிக மதிப்பெண் அளித்தன; அறிகுறிகளையும் பரிந்துரைகளையும் பாருங்கள்.",
  ur: "مقامی جانچ نے AI کے اندازے سے زیادہ اسکور دیا؛ علامات اور تجاویز کا جائزہ لیں۔",
  kn: "ಸ್ಥಳೀಯ ಪರಿಶೀಲನೆ AI ಮೌಲ್ಯಮಾಪನಕ್ಕಿಂತ ಹೆಚ್ಚಿನ ಅಂಕ ನೀಡಿದೆ; ಸೂಚನೆಗಳು ಮತ್ತು ಶಿಫಾರಸುಗಳನ್ನು ಪರಿಶೀಲಿಸಿ.",
  ml: "പ്രാദേശിക പരിശോധന AI വിലയിരുത്തലിനെക്കാൾ ഉയർന്ന സ്കോർ നൽകി; സൂചനകളും നിർദേശങ്ങളും പരിശോധിക്കുക.",
};

const COMBINED_SCORE_NOTES = {
  en: "The score uses the higher of the AI and local assessments; it is not a probability.",
  hi: "स्कोर AI और स्थानीय आकलन में से अधिक है; यह धोखाधड़ी की संभावना नहीं है।",
  gu: "સ્કોર AI અને સ્થાનિક મૂલ્યાંકનમાંના ઊંચા મૂલ્યાંકન પર આધારિત છે; તે સંભાવના નથી.",
  bn: "স্কোরটি AI ও স্থানীয় মূল্যায়নের মধ্যে বেশি মানটি ব্যবহার করে; এটি সম্ভাবনা নয়।",
  mr: "AI आणि स्थानिक मूल्यमापनातील जास्त गुण वापरले आहेत; हा संभाव्यतेचा अंदाज नाही.",
  te: "AI మరియు స్థానిక అంచనాల్లో ఎక్కువ స్కోర్ తీసుకున్నాం; ఇది సంభావ్యత కాదు.",
  ta: "AI மற்றும் உள்ளூர் மதிப்பீடுகளில் அதிகமான மதிப்பெண் பயன்படுத்தப்படுகிறது; இது நிகழ்தகவு அல்ல.",
  ur: "اسکور AI اور مقامی جائزے میں سے زیادہ پر مبنی ہے؛ یہ امکان کی شرح نہیں۔",
  kn: "AI ಮತ್ತು ಸ್ಥಳೀಯ ಮೌಲ್ಯಮಾಪನಗಳಲ್ಲಿ ಹೆಚ್ಚಿನ ಅಂಕವನ್ನು ಬಳಸಲಾಗಿದೆ; ಇದು ಸಂಭವನೀಯತೆ ಅಲ್ಲ.",
  ml: "AI, പ്രാദേശിക വിലയിരുത്തലുകളിൽ ഉയർന്ന സ്കോറാണ് ഉപയോഗിക്കുന്നത്; ഇത് സാധ്യതയുടെ അളവല്ല.",
};

const NEGATED_CREDENTIAL =
  /(?:\b(?:never|do not|don't|avoid)\s+(?:share|send|give|provide|enter|reveal)\s+(?:your\s+)?$|(?:कभी न|नहीं|मत)\s*(?:भेजें|बताएं|साझा करें)|(?:ક્યારેય|નહીં|ન કરો)\s*(?:શેર|મોકલો|આપો)|(?:কখনও|করবেন না|দেবেন না)\s*(?:শেয়ার|পাঠান|দিন)|(?:कधीही|करू नका|देऊ नका)\s*(?:शेअर|पाठवा|द्या)|(?:చేయవద్దు|పంచుకోవద్దు|పంపవద్దు)|(?:பகிர வேண்டாம்|அனுப்ப வேண்டாம்|சொல்ல வேண்டாம்)|(?:نہ دیں|نہ بھیجیں|شیئر نہ کریں|نہ بتائیں)|(?:ಹಂಚಿಕೊಳ್ಳಬೇಡಿ|ಕಳುಹಿಸಬೇಡಿ|ಹೇಳಬೇಡಿ)|(?:പങ്കിടരുത്|അയക്കരുത്|പറയരുത്))\s*$/i;

function dedupe(items) {
  return [...new Set(items)];
}

export class MessageService {
  constructor(aiProvider = null) {
    this.aiProvider = aiProvider;
  }

  async analyze(message, language) {
    const baseline = this.analyzeRules(message, language);
    if (!this.aiProvider || !this.aiProvider.isConfigured) {
      return baseline;
    }

    try {
      const aiResult = await this.aiProvider.analyzeMessage(message, language);
      return MessageService.combineAssessments(
        baseline,
        aiResult,
        this.aiProvider.providerName || "openai"
      );
    } catch (error) {
      const failureCode = error instanceof AIProviderError ? error.failureCode : "provider_unavailable";
      const localizedFallback = localizedText(
        failureCode === "provider_credits_exhausted" ? CREDIT_FALLBACK_NOTES : FALLBACK_NOTES,
        language
      );
      let analysisNote = localizedFallback;
      if (language === "en" && failureCode !== "provider_credits_exhausted") {
        if (failureCode === "provider_timeout") {
          analysisNote = "Live AI timed out, so this result uses the local scam-detection rules instead.";
        } else if (failureCode === "provider_rate_limited") {
          analysisNote = "Live AI is temporarily rate limited, so this result uses the local scam-detection rules instead.";
        } else if (failureCode === "provider_auth_failed") {
          analysisNote = "Live AI credentials were rejected by the provider, so this result uses the local scam-detection rules instead.";
        }
      }
      return {
        ...baseline,
        analysisMethod: "rule_based_fallback",
        analysisNote,
      };
    }
  }

  analyzeRules(message, language) {
    const normalized = normalizeText(message);
    const signals = [];
    const suspiciousPhrases = [];
    let ruleScore = 0;
    const codes = new Set();

    for (const [code, pattern, points, severity] of RULES) {
      if (codes.has(code)) continue;
      const match = pattern.exec(normalized);
      if (!match) continue;
      if (code === "credential_request" && MessageService.isNegated(normalized, match.index)) {
        continue;
      }

      signals.push({
        code,
        severity,
        message: localizedText(SIGNAL_MESSAGES[code], language),
      });
      ruleScore += points;
      const phrase = match[0].trim();
      if (phrase && !suspiciousPhrases.includes(phrase)) {
        suspiciousPhrases.push(phrase.slice(0, 120));
      }
      codes.add(code);
    }

    const { risk: urlRisk, signals: urlSignals } = MessageService.inspectMessageUrls(message, language);
    signals.push(...urlSignals);
    if (urlRisk) {
      ruleScore += Math.min(30, urlRisk);
    }

    const finalScore = Math.min(100, ruleScore);
    return MessageService.formatResult(finalScore, language, signals, suspiciousPhrases, "rule_based_baseline");
  }

  static combineAssessments(baseline, aiResult, providerName = "openai") {
    const localScore = baseline.riskScore;
    const aiScore = aiResult.riskScore;
    const localDominates = localScore > aiScore;
    const providerComponent =
      {
        openai: "openai_responses",
        gemini: "gemini_interactions",
      }[providerName] || "configured_ai_provider";
    const score = Math.max(localScore, aiScore);

    const warnings = [];
    const seenWarnings = new Set();
    for (const warning of [...baseline.warningSigns, ...aiResult.warningSigns]) {
      const key = `${warning.code || ""}::${warning.message || ""}`;
      if (seenWarnings.has(key)) continue;
      warnings.push(warning);
      seenWarnings.add(key);
    }

    return {
      ...baseline,
      analysisMethod: `ai_assisted_${providerName}`,
      analysisComponents: [providerComponent, "local_rules"],
      riskLevel: localizedAssessment(score, baseline.language).riskLevel,
      riskScore: score,
      summary: localDominates ? baseline.summary : aiResult.summary,
      analysisNote: localizedText(
        localDominates ? LOCAL_SCORE_NOTES : COMBINED_SCORE_NOTES,
        baseline.language
      ),
      reasons: dedupe([...aiResult.reasons, ...baseline.reasons]),
      suspiciousPhrases: dedupe([...aiResult.suspiciousPhrases, ...baseline.suspiciousPhrases]),
      warningSigns: warnings,
      recommendations: dedupe([...aiResult.recommendations, ...baseline.recommendations]),
      uncertainty: aiResult.uncertainty,
      uncertaintyReasons: aiResult.uncertaintyReasons,
    };
  }

  static isNegated(text, matchStart) {
    const prefix = text.slice(Math.max(0, matchStart - 42), matchStart);
    return NEGATED_CREDENTIAL.test(prefix);
  }

  static inspectMessageUrls(message, language) {
    const urls = extractUrls(message);
    if (!urls.length) return { risk: 0, signals: [] };

    let maxRisk = 0;
    const combined = [];
    const seen = new Set();
    for (const url of urls) {
      try {
        const { score, signals } = inspectUrl(url, language);
        if (score > maxRisk) maxRisk = score;
        for (const signal of signals) {
          if (!seen.has(signal.code)) {
            combined.push(signal);
            seen.add(signal.code);
          }
        }
      } catch {
        // Ignore malformed extracted URL fragments inside message text.
      }
    }
    if (maxRisk) {
      combined.unshift({
        code: "suspicious_link",
        severity: maxRisk >= 31 ? "HIGH" : "MEDIUM",
        message: localizedText(NO_SUSPICIOUS_LINK, language),
      });
    }
    return { risk: maxRisk, signals: combined };
  }

  static formatResult(score, language, signals, suspiciousPhrases, method) {
    const assessment = localizedAssessment(score, language);
    const reasons = dedupe(signals.map((signal) => signal.message));
    if (!reasons.length) {
      reasons.push(localizedText(NO_MESSAGE_RISK, language));
    }
    return {
      success: true,
      language,
      analysisMethod: method,
      riskLevel: assessment.riskLevel,
      riskScore: Math.max(0, Math.min(100, Math.trunc(score))),
      summary: assessment.summary,
      reasons,
      suspiciousPhrases,
      warningSigns: signals.map(({ points: _points, ...rest }) => rest),
      recommendations: assessment.recommendations,
    };
  }
}
