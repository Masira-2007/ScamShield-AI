"""Explainable scam-indicator analysis for the ten supported Indian languages."""

import re

from ..models.risk_classifier import RiskClassifier
from ..utils.risk_scoring import NO_MESSAGE_INDICATORS, localized_assessment
from ..utils.languages import localized_text
from ..url_analyzer import extract_urls, inspect_url
from .openai_provider import AIProviderError
from .nlp_service import normalize_text, tokenize


RULES = (
    ("high_pressure", re.compile(r"\b(?:urgent|immediately|act now|right away|final warning|within\s+\d+\s+hours?|account(?: is| will be)?\s+(?:locked|suspended|closed))\b|तुरंत|तत्काल|अभी कार्यवाही|आज ही|जल्दी करें|खाता\s*(?:बंद|लॉक|निलंबित)|તાત્કાલિક|હમણાં જ|અત્યારે જ|ખાતું\s*(?:બંધ|લોક)|জরুরি|এখনই|অ্যাকাউন্ট\s*(?:বন্ধ|লক)|तात्काळ|लगेच|आत्ताच|खाते\s*(?:बंद|लॉक)|అత్యవసరం|వెంటనే|ఇప్పుడే|ఖాతా\s*(?:మూసివేయబడింది|నిలిపివేయబడింది)|அவசரம்|உடனே|இப்போதே|கணக்கு\s*(?:முடக்கப்பட்டது|நிறுத்தப்பட்டது)|فوری|فوراً|ابھی|اکاؤنٹ\s*(?:بند|لاک)|ತುರ್ತು|ತಕ್ಷಣ|ಈಗಲೇ|ಖಾತೆ\s*(?:ಮುಚ್ಚಲಾಗಿದೆ|ನಿಲ್ಲಿಸಲಾಗಿದೆ)|അടിയന്തിരം|ഉടൻ|ഇപ്പോൾ തന്നെ|അക്കൗണ്ട്\s*(?:അടച്ചു|തടഞ്ഞു)", re.IGNORECASE), 18, "MEDIUM"),
    ("credential_request", re.compile(r"\b(?:otp|one[- ]time (?:password|code)|password|passcode|pin|cvv|security code|card details|bank details)\b|ओटीपी|ओटिपी|वन टाइम पासवर्ड|पासवर्ड|पिन|गोपनीय कोड|સુરક્ષા કોડ|પાસવર્ડ|પિન|ઓટીપી|ওটিপি|পাসওয়ার্ড|পিন|पासवर्ड|पिन|ఓటీపీ|పాస్‌వర్డ్|పిన్|ஒடிபி|கடவுச்சொல்|பின் குறியீடு|او ٹی پی|پاس ورڈ|پن|ಒಟಿಪಿ|ಪಾಸ್‌ವರ್ಡ್|ಪಿನ್|ഒടിപി|പാസ്‌വേഡ്|പിൻ", re.IGNORECASE), 30, "HIGH"),
    ("payment_request", re.compile(r"\b(?:send (?:money|payment|crypto)|pay (?:the |a |an )?(?:fee|tax|customs)|transfer (?:money|funds)|verification fee|gift card|wire transfer)\b|पैसे भेजें|राशि भेजें|भुगतान करें|शुल्क जमा करें|फीस जमा करें|धनराशि ट्रांसफर|પૈસા મોકલો|ફી ભરો|ચુકવણી કરો|টাকা পাঠান|ফি জমা দিন|পেমেন্ট করুন|पैसे पाठवा|शुल्क भरा|रक्कम पाठवा|డబ్బు పంపండి|ఫీజు చెల్లించండి|చెల్లింపు చేయండి|பணம் அனுப்பு|கட்டணம் செலுத்து|ادائیگی کریں|پیسے بھیجیں|فیس ادا کریں|ಹಣ ಕಳುಹಿಸಿ|ಶುಲ್ಕ ಪಾವತಿಸಿ|ಪಾವತಿ ಮಾಡಿ|പണം അയയ്ക്കുക|ഫീസ് അടയ്ക്കുക|പണം നൽകുക", re.IGNORECASE), 22, "MEDIUM"),
    ("impersonation", re.compile(r"\b(?:bank|government|tax office|police|delivery|support)\b.{0,55}\b(?:verify|confirm|unlock|restore|suspend|account)\b|\b(?:verify|confirm|unlock|restore|suspend)\b.{0,55}\b(?:bank|government|tax office|account|parcel|delivery)\b|(?=.*(?:बैंक|सरकार|आयकर विभाग|पुलिस|डिलीवरी|खाता))(?=.*(?:सत्यापन|पुष्टि|अनलॉक|बंद|लॉक|जमा))|(?=.*(?:બૅંક|સરકાર|પોલીસ|ખાતું|ડિલિવરી))(?=.*(?:ચકાસો|પુષ્ટિ|બંધ|લોક|જમા))|(?=.*(?:ব্যাংক|সরকার|পুলিশ|অ্যাকাউন্ট|ডেলিভারি))(?=.*(?:যাচাই|নিশ্চিত|বন্ধ|লক|জমা))|(?=.*(?:बँक|सरकार|पोलीस|खाते|वितरण))(?=.*(?:तपासा|पुष्टी|बंद|लॉक|जमा))|(?=.*(?:బ్యాంకు|ప్రభుత్వం|పోలీసు|ఖాతా|డెలివరీ))(?=.*(?:ధృవీకరించ|నిర్ధారించ|మూసివేయ|నిలిపి|చెల్లించ))|(?=.*(?:வங்கி|அரசு|காவல்|கணக்கு|விநியோகம்))(?=.*(?:சரிபார்க்க|உறுதிப்படுத்த|முடக்க|நிறுத்த|செலுத்த))|(?=.*(?:بینک|حکومت|پولیس|اکاؤنٹ|ترسیل))(?=.*(?:تصدیق|بند|لاک|جمع|ادا))|(?=.*(?:ಬ್ಯಾಂಕ್|ಸರ್ಕಾರ|ಪೊಲೀಸ್|ಖಾತೆ|ವಿತರಣೆ))(?=.*(?:ಪರಿಶೀಲಿಸಿ|ದೃಢೀಕರಿಸಿ|ಮುಚ್ಚಿ|ನಿಲ್ಲಿಸಿ|ಪಾವತಿಸಿ))|(?=.*(?:ബാങ്ക്|സർക്കാർ|പോലീസ്|അക്കൗണ്ട്|വിതരണം))(?=.*(?:സ്ഥിരീകരി|പരിശോധി|അടച്ചു|തടഞ്ഞു|അടയ്ക്കുക))", re.IGNORECASE), 20, "MEDIUM"),
    ("unexpected_prize", re.compile(r"\b(?:you (?:have )?won|winner|lottery|prize|reward|claim your (?:prize|reward|cash))\b|आपने.{0,20}जीता|इनाम|लॉटरी|पुरस्कार|विजेता|ઇનામ|લોટરી|વિજેતા|পুরস্কার|লটারি|বিজয়ী|बक्षीस|लॉटरी|विजेता|బహుమతి|లాటరీ|విజేత|பரிசு|லாட்டரி|வெற்றியாளர்|انعام|لاٹری|فاتح|ಬಹುಮಾನ|ಲಾಟರಿ|ವಿಜೇತ|സമ്മാനം|ലോട്ടറി|വിജയി", re.IGNORECASE), 22, "MEDIUM"),
    ("social_engineering", re.compile(r"\b(?:keep (?:this )?confidential|do not tell anyone|don't tell anyone|act alone|bypass the normal process)\b|किसी को न बताएं|गोपनीय रखें|किसी से साझा न करें|કોઈને કહેશો નહીં|ગુપ્ત રાખો|কাউকে বলবেন না|গোপন রাখুন|कुणालाही सांगू नका|गुप्त ठेवा|ఎవరికీ చెప్పకండి|రహస్యంగా ఉంచండి|யாரிடமும் சொல்லாதீர்கள்|ரகசியமாக வையுங்கள்|کسی کو نہ بتائیں|خفیہ رکھیں|ಯಾರಿಗೂ ಹೇಳಬೇಡಿ|ಗೌಪ್ಯವಾಗಿಡಿ|ആരോടും പറയരുത്|രഹസ്യമായി സൂക്ഷിക്കുക", re.IGNORECASE), 20, "MEDIUM"),
)

SIGNAL_MESSAGES = {
    "high_pressure": {"en": "Uses urgent or threatening language", "hi": "तत्काल या धमकी भरी भाषा का उपयोग करता है", "gu": "તાત્કાલિક અથવા ધમકીભરી ભાષાનો ઉપયોગ કરે છે", "bn": "জরুরি বা হুমকিমূলক ভাষা ব্যবহার করে", "mr": "तातडीची किंवा धमकीची भाषा वापरते", "te": "అత్యవసర లేదా బెదిరింపు భాషను ఉపయోగిస్తుంది", "ta": "அவசர அல்லது அச்சுறுத்தும் மொழியைப் பயன்படுத்துகிறது", "ur": "فوری یا دھمکی آمیز زبان استعمال کرتا ہے", "kn": "ತುರ್ತು ಅಥವಾ ಬೆದರಿಕೆಯ ಭಾಷೆಯನ್ನು ಬಳಸುತ್ತದೆ", "ml": "അടിയന്തരമോ ഭീഷണിപ്പെടുത്തുന്നതോ ആയ ഭാഷ ഉപയോഗിക്കുന്നു"},
    "credential_request": {"en": "Requests a one-time code, password, or sensitive information", "hi": "OTP, पासवर्ड या संवेदनशील जानकारी मांगता है", "gu": "OTP, પાસવર્ડ અથવા સંવેદનશીલ માહિતી માંગે છે", "bn": "OTP, পাসওয়ার্ড বা সংবেদনশীল তথ্য চায়", "mr": "OTP, पासवर्ड किंवा संवेदनशील माहिती मागते", "te": "OTP, పాస్‌వర్డ్ లేదా సున్నితమైన సమాచారాన్ని అడుగుతుంది", "ta": "OTP, கடவுச்சொல் அல்லது முக்கியமான தகவலைக் கேட்கிறது", "ur": "OTP، پاس ورڈ یا حساس معلومات مانگتا ہے", "kn": "OTP, ಪಾಸ್‌ವರ್ಡ್ ಅಥವಾ ಸೂಕ್ಷ್ಮ ಮಾಹಿತಿಯನ್ನು ಕೇಳುತ್ತದೆ", "ml": "OTP, പാസ്‌വേഡ് അല്ലെങ്കിൽ രഹസ്യവിവരങ്ങൾ ആവശ്യപ്പെടുന്നു"},
    "payment_request": {"en": "Requests an unexpected payment or transfer", "hi": "अनपेक्षित भुगतान या धन हस्तांतरण मांगता है", "gu": "અનપેક્ષિત ચુકવણી અથવા નાણાં ટ્રાન્સફર માંગે છે", "bn": "অপ্রত্যাশিত পেমেন্ট বা টাকা পাঠাতে বলে", "mr": "अनपेक्षित पेमेंट किंवा पैसे पाठवण्यास सांगते", "te": "అనూహ్య చెల్లింపు లేదా నగదు బదిలీని కోరుతుంది", "ta": "எதிர்பாராத கட்டணம் அல்லது பணப் பரிமாற்றத்தைக் கோருகிறது", "ur": "غیر متوقع ادائیگی یا رقم کی منتقلی مانگتا ہے", "kn": "ಅನಿರೀಕ್ಷಿತ ಪಾವತಿ ಅಥವಾ ಹಣ ವರ್ಗಾವಣೆಯನ್ನು ಕೇಳುತ್ತದೆ", "ml": "അപ്രതീക്ഷിത പേയ്‌മെന്റോ പണമിടപാടോ ആവശ്യപ്പെടുന്നു"},
    "impersonation": {"en": "May impersonate a bank, government office, or delivery service", "hi": "बैंक, सरकारी विभाग या डिलीवरी सेवा का रूप धर सकता है", "gu": "બૅંક, સરકારી કચેરી અથવા ડિલિવરી સેવાનો ઢોંગ હોઈ શકે છે", "bn": "ব্যাংক, সরকারি দপ্তর বা ডেলিভারি পরিষেবার ছদ্মবেশ হতে পারে", "mr": "बँक, सरकारी कार्यालय किंवा वितरण सेवेचे सोंग असू शकते", "te": "బ్యాంకు, ప్రభుత్వ కార్యాలయం లేదా డెలివరీ సేవగా నటించి ఉండవచ్చు", "ta": "வங்கி, அரசு அலுவலகம் அல்லது விநியோகச் சேவையாக ஆள்மாறாட்டம் செய்திருக்கலாம்", "ur": "بینک، سرکاری دفتر یا ترسیلی خدمت کا روپ دھار سکتا ہے", "kn": "ಬ್ಯಾಂಕ್, ಸರ್ಕಾರಿ ಕಚೇರಿ ಅಥವಾ ವಿತರಣಾ ಸೇವೆಯಂತೆ ನಟಿಸಿರಬಹುದು", "ml": "ബാങ്ക്, സർക്കാർ ഓഫീസ് അല്ലെങ്കിൽ ഡെലിവറി സേവനമായി നടിച്ചിരിക്കാം"},
    "unexpected_prize": {"en": "Mentions an unexpected prize, lottery, or reward", "hi": "अनपेक्षित इनाम, लॉटरी या पुरस्कार का उल्लेख करता है", "gu": "અનપેક્ષિત ઇનામ, લોટરી અથવા પુરસ્કારનો ઉલ્લેખ કરે છે", "bn": "অপ্রত্যাশিত পুরস্কার বা লটারির কথা বলে", "mr": "अनपेक्षित बक्षीस, लॉटरी किंवा पुरस्काराचा उल्लेख करते", "te": "అనూహ్య బహుమతి లేదా లాటరీని ప్రస్తావిస్తుంది", "ta": "எதிர்பாராத பரிசு அல்லது லாட்டரியைக் குறிப்பிடுகிறது", "ur": "غیر متوقع انعام یا لاٹری کا ذکر کرتا ہے", "kn": "ಅನಿರೀಕ್ಷಿತ ಬಹುಮಾನ ಅಥವಾ ಲಾಟರಿಯನ್ನು ಉಲ್ಲೇಖಿಸುತ್ತದೆ", "ml": "പ്രതീക്ഷിക്കാത്ത സമ്മാനമോ ലോട്ടറിയോ പരാമർശിക്കുന്നു"},
    "social_engineering": {"en": "Uses secrecy or isolation to pressure the recipient", "hi": "गोपनीयता या अलगाव के जरिए दबाव बनाता है", "gu": "ગુપ્તતા અથવા અલગાવ દ્વારા દબાણ કરે છે", "bn": "গোপনীয়তা বা বিচ্ছিন্নতার মাধ্যমে চাপ দেয়", "mr": "गुप्तता किंवा एकटेपणाद्वारे दबाव आणते", "te": "రహస్యంగా ఉంచమని లేదా ఒంటరిగా వ్యవహరించమని ఒత్తిడి చేస్తుంది", "ta": "ரகசியம் அல்லது தனிமைப்படுத்தல் மூலம் அழுத்தம் கொடுக்கிறது", "ur": "رازداری یا تنہائی کے ذریعے دباؤ ڈالتا ہے", "kn": "ಗೌಪ್ಯತೆ ಅಥವಾ ಪ್ರತ್ಯೇಕತೆಯ ಮೂಲಕ ಒತ್ತಡ ಹೇರುತ್ತದೆ", "ml": "രഹസ്യമായിരിക്കാനോ ഒറ്റയ്ക്ക് പ്രവർത്തിക്കാനോ സമ്മർദ്ദം ചെലുത്തുന്നു"},
}

NO_SUSPICIOUS_LINK = {"en": "The message contains a structurally suspicious link", "hi": "संदेश में संदिग्ध लिंक की संरचना मिली", "gu": "સંદેશમાં શંકાસ્પદ લિંકની રચના મળી", "bn": "বার্তায় সন্দেহজনক লিংকের গঠন পাওয়া গেছে", "mr": "संदेशात संशयास्पद लिंकची रचना आढळली", "te": "సందేశంలో అనుమానాస్పద లింక్ నిర్మాణం ఉంది", "ta": "செய்தியில் சந்தேகத்திற்குரிய இணைப்பு அமைப்பு உள்ளது", "ur": "پیغام میں مشکوک لنک کی ساخت موجود ہے", "kn": "ಸಂದೇಶದಲ್ಲಿ ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್ ರಚನೆ ಇದೆ", "ml": "സന്ദേശത്തിൽ സംശയകരമായ ലിങ്ക് ഘടനയുണ്ട്"}
NO_MESSAGE_RISK = {"en": "No high-risk indicators were detected.", "hi": "उच्च जोखिम के संकेत नहीं मिले।", "gu": "ઊંચા જોખમના સંકેતો મળ્યા નથી.", "bn": "উচ্চ ঝুঁকির কোনো লক্ষণ পাওয়া যায়নি।", "mr": "उच्च जोखमीची चिन्हे आढळली नाहीत.", "te": "అధిక ప్రమాద సూచనలు కనిపించలేదు.", "ta": "அதிக ஆபத்து அறிகுறிகள் எதுவும் கண்டறியப்படவில்லை.", "ur": "زیادہ خطرے کی کوئی علامت نہیں ملی۔", "kn": "ಹೆಚ್ಚಿನ ಅಪಾಯದ ಸೂಚನೆಗಳು ಕಂಡುಬಂದಿಲ್ಲ.", "ml": "ഉയർന്ന അപകടസൂചനകളൊന്നും കണ്ടെത്തിയില്ല."}
FALLBACK_NOTES = {
    "en": "AI analysis was unavailable; this result uses the local detection rules.",
    "hi": "AI विश्लेषण उपलब्ध नहीं था; यह परिणाम स्थानीय पहचान नियमों पर आधारित है।",
    "gu": "AI વિશ્લેષણ ઉપલબ્ધ ન હતું; આ પરિણામ સ્થાનિક ઓળખ નિયમો પર આધારિત છે.",
    "bn": "AI বিশ্লেষণ পাওয়া যায়নি; এই ফল স্থানীয় শনাক্তকরণ নিয়মের ভিত্তিতে তৈরি।",
    "mr": "AI विश्लेषण उपलब्ध नव्हते; हा निकाल स्थानिक तपासणी नियमांवर आधारित आहे.",
    "te": "AI విశ్లేషణ అందుబాటులో లేదు; ఈ ఫలితం స్థానిక గుర్తింపు నియమాలపై ఆధారపడింది.",
    "ta": "AI பகுப்பாய்வு கிடைக்கவில்லை; இந்த முடிவு உள்ளூர் கண்டறிதல் விதிகளைப் பயன்படுத்துகிறது.",
    "ur": "AI تجزیہ دستیاب نہیں تھا؛ یہ نتیجہ مقامی جانچ کے اصولوں پر مبنی ہے۔",
    "kn": "AI ವಿಶ್ಲೇಷಣೆ ಲಭ್ಯವಿರಲಿಲ್ಲ; ಈ ಫಲಿತಾಂಶ ಸ್ಥಳೀಯ ಪತ್ತೆ ನಿಯಮಗಳನ್ನು ಬಳಸುತ್ತದೆ.",
    "ml": "AI വിശകലനം ലഭ്യമല്ലായിരുന്നു; ഈ ഫലം പ്രാദേശിക കണ്ടെത്തൽ നിയമങ്ങൾ ഉപയോഗിക്കുന്നു.",
}
FALLBACK_MODEL_NOTES = {
    "en": "AI analysis was unavailable; this result uses local rules and the configured classifier.",
    "hi": "AI विश्लेषण उपलब्ध नहीं था; यह परिणाम स्थानीय नियमों और कॉन्फ़िगर किए गए क्लासिफ़ायर पर आधारित है।",
    "gu": "AI વિશ્લેષણ ઉપલબ્ધ ન હતું; આ પરિણામ સ્થાનિક નિયમો અને ગોઠવેલા વર્ગીકરણ મોડેલ પર આધારિત છે.",
    "bn": "AI বিশ্লেষণ পাওয়া যায়নি; এই ফল স্থানীয় নিয়ম ও কনফিগার করা শ্রেণিবিভাগ মডেলের ভিত্তিতে তৈরি।",
    "mr": "AI विश्लेषण उपलब्ध नव्हते; हा निकाल स्थानिक नियम आणि कॉन्फिगर केलेल्या वर्गीकरण मॉडेलवर आधारित आहे.",
    "te": "AI విశ్లేషణ అందుబాటులో లేదు; ఈ ఫలితం స్థానిక నియమాలు మరియు కాన్ఫిగర్ చేసిన వర్గీకరణ నమూనాపై ఆధారపడింది.",
    "ta": "AI பகுப்பாய்வு கிடைக்கவில்லை; இந்த முடிவு உள்ளூர் விதிகளையும் அமைக்கப்பட்ட வகைப்பான் மாதிரியையும் பயன்படுத்துகிறது.",
    "ur": "AI تجزیہ دستیاب نہیں تھا؛ یہ نتیجہ مقامی اصولوں اور ترتیب دیے گئے درجہ بندی ماڈل پر مبنی ہے۔",
    "kn": "AI ವಿಶ್ಲೇಷಣೆ ಲಭ್ಯವಿರಲಿಲ್ಲ; ಈ ಫಲಿತಾಂಶ ಸ್ಥಳೀಯ ನಿಯಮಗಳು ಮತ್ತು ಕಾನ್ಫಿಗರ್ ಮಾಡಿದ ವರ್ಗೀಕರಣ ಮಾದರಿಯನ್ನು ಬಳಸುತ್ತದೆ.",
    "ml": "AI വിശകലനം ലഭ്യമല്ലായിരുന്നു; ഈ ഫലം പ്രാദേശിക നിയമങ്ങളും ക്രമീകരിച്ച ക്ലാസിഫയറും ഉപയോഗിക്കുന്നു.",
}
CREDIT_FALLBACK_NOTES = {
    "en": "Live AI is unavailable because the provider account has no API credits; this result uses local detection. Add provider credits before expecting AI-assisted analysis.",
    "hi": "प्रदाता खाते में API क्रेडिट न होने से लाइव AI उपलब्ध नहीं है; यह परिणाम स्थानीय पहचान पर आधारित है। AI-सहायित विश्लेषण के लिए प्रदाता खाते में क्रेडिट जोड़ें।",
    "gu": "પ્રદાતા ખાતામાં API ક્રેડિટ ન હોવાથી લાઇવ AI ઉપલબ્ધ નથી; આ પરિણામ સ્થાનિક તપાસ પર આધારિત છે. AI સહાયિત વિશ્લેષણ માટે પ્રદાતા ખાતામાં ક્રેડિટ ઉમેરો.",
    "bn": "প্রদানকারীর অ্যাকাউন্টে API ক্রেডিট না থাকায় লাইভ AI উপলভ্য নয়; এই ফল স্থানীয় শনাক্তকরণের ভিত্তিতে তৈরি। AI-সহায়িত বিশ্লেষণের জন্য প্রদানকারীর অ্যাকাউন্টে ক্রেডিট যোগ করুন।",
    "mr": "प्रदाता खात्यात API क्रेडिट नसल्यामुळे लाइव्ह AI उपलब्ध नाही; हा निकाल स्थानिक तपासणीवर आधारित आहे. AI-सहाय्यित विश्लेषणासाठी प्रदात्याच्या खात्यात क्रेडिट जोडा.",
    "te": "ప్రొవైడర్ ఖాతాలో API క్రెడిట్‌లు లేనందున ప్రత్యక్ష AI అందుబాటులో లేదు; ఈ ఫలితం స్థానిక తనిఖీపై ఆధారపడి ఉంటుంది. AI సహాయక విశ్లేషణ కోసం ప్రొవైడర్ ఖాతాలో క్రెడిట్‌లు జోడించండి.",
    "ta": "வழங்குநர் கணக்கில் API கிரெடிட்கள் இல்லாததால் நேரடி AI கிடைக்கவில்லை; இந்த முடிவு உள்ளூர் கண்டறிதலைப் பயன்படுத்துகிறது. AI உதவியுடன் பகுப்பாய்வு பெற வழங்குநர் கணக்கில் கிரெடிட்களைச் சேர்க்கவும்.",
    "ur": "فراہم کنندہ کے اکاؤنٹ میں API کریڈٹس نہیں ہیں، اس لیے لائیو AI دستیاب نہیں؛ یہ نتیجہ مقامی جانچ پر مبنی ہے۔ AI معاون تجزیے کے لیے فراہم کنندہ کے اکاؤنٹ میں کریڈٹس شامل کریں۔",
    "kn": "ಪೂರೈಕೆದಾರರ ಖಾತೆಯಲ್ಲಿ API ಕ್ರೆಡಿಟ್‌ಗಳಿಲ್ಲದ ಕಾರಣ ಲೈವ್ AI ಲಭ್ಯವಿಲ್ಲ; ಈ ಫಲಿತಾಂಶ ಸ್ಥಳೀಯ ಪರಿಶೀಲನೆಯನ್ನು ಬಳಸುತ್ತದೆ. AI ಸಹಾಯದ ವಿಶ್ಲೇಷಣೆಗೆ ಪೂರೈಕೆದಾರರ ಖಾತೆಗೆ ಕ್ರೆಡಿಟ್ ಸೇರಿಸಿ.",
    "ml": "ദാതാവിന്റെ അക്കൗണ്ടിൽ API ക്രെഡിറ്റുകൾ ഇല്ലാത്തതിനാൽ ലൈവ് AI ലഭ്യമല്ല; ഈ ഫലം പ്രാദേശിക പരിശോധനയാണ് ഉപയോഗിക്കുന്നത്. AI സഹായത്തോടെയുള്ള വിശകലനത്തിന് ദാതാവിന്റെ അക്കൗണ്ടിൽ ക്രെഡിറ്റുകൾ ചേർക്കുക.",
}
LOCAL_SCORE_NOTES = {
    "en": "Local checks raised the score above the AI assessment; review the listed indicators and recommendations.",
    "hi": "स्थानीय जाँच ने AI आकलन से अधिक स्कोर दिया; सूचीबद्ध संकेतों और सुझावों की समीक्षा करें।",
    "gu": "સ્થાનિક તપાસે AI મૂલ્યાંકન કરતાં ઊંચો સ્કોર આપ્યો; સંકેતો અને સૂચનોની સમીક્ષા કરો.",
    "bn": "স্থানীয় যাচাই AI মূল্যায়নের চেয়ে বেশি স্কোর দিয়েছে; লক্ষণ ও পরামর্শ পর্যালোচনা করুন।",
    "mr": "स्थानिक तपासणीने AI पेक्षा जास्त गुण दिले; चिन्हे आणि शिफारसी तपासा.",
    "te": "స్థానిక తనిఖీలు AI అంచనాకంటే ఎక్కువ స్కోర్ ఇచ్చాయి; సూచనలు మరియు సిఫార్సులను సమీక్షించండి.",
    "ta": "உள்ளூர் சரிபார்ப்புகள் AI மதிப்பீட்டை விட அதிக மதிப்பெண் அளித்தன; அறிகுறிகளையும் பரிந்துரைகளையும் பாருங்கள்.",
    "ur": "مقامی جانچ نے AI کے اندازے سے زیادہ اسکور دیا؛ علامات اور تجاویز کا جائزہ لیں۔",
    "kn": "ಸ್ಥಳೀಯ ಪರಿಶೀಲನೆ AI ಮೌಲ್ಯಮಾಪನಕ್ಕಿಂತ ಹೆಚ್ಚಿನ ಅಂಕ ನೀಡಿದೆ; ಸೂಚನೆಗಳು ಮತ್ತು ಶಿಫಾರಸುಗಳನ್ನು ಪರಿಶೀಲಿಸಿ.",
    "ml": "പ്രാദേശിക പരിശോധന AI വിലയിരുത്തലിനെക്കാൾ ഉയർന്ന സ്കോർ നൽകി; സൂചനകളും നിർദേശങ്ങളും പരിശോധിക്കുക.",
}
COMBINED_SCORE_NOTES = {
    "en": "The score uses the higher of the AI and local assessments; it is not a probability.",
    "hi": "स्कोर AI और स्थानीय आकलन में से अधिक है; यह धोखाधड़ी की संभावना नहीं है।",
    "gu": "સ્કોર AI અને સ્થાનિક મૂલ્યાંકનમાંના ઊંચા મૂલ્યાંકન પર આધારિત છે; તે સંભાવના નથી.",
    "bn": "স্কোরটি AI ও স্থানীয় মূল্যায়নের মধ্যে বেশি মানটি ব্যবহার করে; এটি সম্ভাবনা নয়।",
    "mr": "AI आणि स्थानिक मूल्यमापनातील जास्त गुण वापरले आहेत; हा संभाव्यतेचा अंदाज नाही.",
    "te": "AI మరియు స్థానిక అంచనాల్లో ఎక్కువ స్కోర్ తీసుకున్నాం; ఇది సంభావ్యత కాదు.",
    "ta": "AI மற்றும் உள்ளூர் மதிப்பீடுகளில் அதிகமான மதிப்பெண் பயன்படுத்தப்படுகிறது; இது நிகழ்தகவு அல்ல.",
    "ur": "اسکور AI اور مقامی جائزے میں سے زیادہ پر مبنی ہے؛ یہ امکان کی شرح نہیں۔",
    "kn": "AI ಮತ್ತು ಸ್ಥಳೀಯ ಮೌಲ್ಯಮಾಪನಗಳಲ್ಲಿ ಹೆಚ್ಚಿನ ಅಂಕವನ್ನು ಬಳಸಲಾಗಿದೆ; ಇದು ಸಂಭವನೀಯತೆ ಅಲ್ಲ.",
    "ml": "AI, പ്രാദേശിക വിലയിരുത്തലുകളിൽ ഉയർന്ന സ്കോറാണ് ഉപയോഗിക്കുന്നത്; ഇത് സാധ്യതയുടെ അളവല്ല.",
}

NEGATED_CREDENTIAL = re.compile(
    r"(?:\b(?:never|do not|don't|avoid)\s+(?:share|send|give|provide|enter|reveal)\s+(?:your\s+)?$|"
    r"(?:कभी न|नहीं|मत)\s*(?:भेजें|बताएं|साझा करें)|(?:ક્યારેય|નહીં|ન કરો)\s*(?:શેર|મોકલો|આપો)|"
    r"(?:কখনও|করবেন না|দেবেন না)\s*(?:শেয়ার|পাঠান|দিন)|(?:कधीही|करू नका|देऊ नका)\s*(?:शेअर|पाठवा|द्या)|"
    r"(?:చేయవద్దు|పంచుకోవద్దు|పంపవద్దు)|(?:பகிர வேண்டாம்|அனுப்ப வேண்டாம்|சொல்ல வேண்டாம்)|"
    r"(?:نہ دیں|نہ بھیجیں|شیئر نہ کریں|نہ بتائیں)|(?:ಹಂಚಿಕೊಳ್ಳಬೇಡಿ|ಕಳುಹಿಸಬೇಡಿ|ಹೇಳಬೇಡಿ)|(?:പങ്കിടരുത്|അയക്കരുത്|പറയരുത്))\s*$",
    re.IGNORECASE,
)


class MessageService:
    def __init__(self, classifier: RiskClassifier, ai_provider=None) -> None:
        self.classifier = classifier
        self.ai_provider = ai_provider

    def analyze(self, message: str, language: str) -> dict:
        baseline = self._analyze_rules(message, language)
        if not self.ai_provider or not self.ai_provider.is_configured:
            return baseline

        try:
            ai_result = self.ai_provider.analyze_message(message, language)
        except AIProviderError as error:
            fallback = dict(baseline)
            fallback["analysisMethod"] = (
                "nlp_rules_and_ml_fallback"
                if baseline["analysisMethod"] == "nlp_rules_and_ml"
                else "rule_based_fallback"
            )
            fallback["analysisNote"] = localized_text(
                CREDIT_FALLBACK_NOTES
                if error.failure_code == "provider_credits_exhausted"
                else FALLBACK_MODEL_NOTES
                if baseline["analysisMethod"] == "nlp_rules_and_ml"
                else FALLBACK_NOTES,
                language,
            )
            return fallback

        return self._combine_assessments(
            baseline,
            ai_result,
            getattr(self.ai_provider, "provider_name", "openai"),
        )

    def _analyze_rules(self, message: str, language: str) -> dict:
        normalized = normalize_text(message)
        classifier_text = " ".join(tokenize(message))
        signals: list[dict] = []
        suspicious_phrases: list[str] = []
        rule_score = 0
        codes: set[str] = set()

        for code, pattern, points, severity in RULES:
            if code in codes:
                continue
            match = pattern.search(normalized)
            if not match:
                continue
            if code == "credential_request" and self._is_negated(normalized, match.start()):
                continue

            signals.append({
                "code": code,
                "severity": severity,
                "message": localized_text(SIGNAL_MESSAGES[code], language),
            })
            rule_score += points
            phrase = match.group(0).strip()
            if phrase and phrase not in suspicious_phrases:
                suspicious_phrases.append(phrase[:120])
            codes.add(code)

        url_risk, url_signals = self._inspect_message_urls(message, language)
        signals.extend(url_signals)
        if url_risk:
            rule_score += min(30, url_risk)

        model_score = self.classifier.scam_score(classifier_text)
        if model_score is None:
            final_score = min(100, rule_score)
            method = "rule_based_baseline"
        else:
            final_score = round(0.75 * min(100, rule_score) + 0.25 * model_score)
            method = "nlp_rules_and_ml"

        return self._format_result(
            final_score,
            language,
            signals,
            suspicious_phrases,
            method,
        )

    @staticmethod
    def _combine_assessments(
        baseline: dict,
        ai_result: dict,
        provider_name: str = "openai",
    ) -> dict:
        local_score = baseline["riskScore"]
        ai_score = ai_result["riskScore"]
        local_assessment_dominates = local_score > ai_score
        provider_component = {
            "openai": "openai_responses",
            "gemini": "gemini_generate_content",
        }.get(provider_name, "configured_ai_provider")
        score = max(local_score, ai_score)
        warnings: list[dict] = []
        seen_warnings: set[tuple[str, str]] = set()
        for warning in [*baseline["warningSigns"], *ai_result["warningSigns"]]:
            key = (warning.get("code", ""), warning.get("message", ""))
            if key in seen_warnings:
                continue
            warnings.append(warning)
            seen_warnings.add(key)

        merged = dict(baseline)
        merged.update(
            {
                "analysisMethod": f"ai_assisted_{provider_name}",
                "analysisComponents": [
                    provider_component,
                    "local_rules",
                    *(["scikit_learn"] if baseline["analysisMethod"] == "nlp_rules_and_ml" else []),
                ],
                "riskLevel": localized_assessment(score, baseline["language"])["riskLevel"],
                "riskScore": score,
                "summary": baseline["summary"] if local_assessment_dominates else ai_result["summary"],
                "analysisNote": localized_text(
                    LOCAL_SCORE_NOTES if local_assessment_dominates else COMBINED_SCORE_NOTES,
                    baseline["language"],
                ),
                "reasons": list(dict.fromkeys([*ai_result["reasons"], *baseline["reasons"]])),
                "suspiciousPhrases": list(
                    dict.fromkeys([*ai_result["suspiciousPhrases"], *baseline["suspiciousPhrases"]])
                ),
                "warningSigns": warnings,
                "recommendations": list(
                    dict.fromkeys([*ai_result["recommendations"], *baseline["recommendations"]])
                ),
                "uncertainty": ai_result["uncertainty"],
                "uncertaintyReasons": ai_result["uncertaintyReasons"],
            }
        )
        return merged

    @staticmethod
    def _is_negated(text: str, match_start: int) -> bool:
        prefix = text[max(0, match_start - 42) : match_start]
        return bool(NEGATED_CREDENTIAL.search(prefix))

    @staticmethod
    def _inspect_message_urls(message: str, language: str) -> tuple[int, list[dict]]:
        urls = extract_urls(message)
        if not urls:
            return 0, []

        results = [inspect_url(url, language) for url in urls]
        risk = max((score for score, _signals in results), default=0)
        combined: list[dict] = []
        seen: set[str] = set()
        for _score, signals in results:
            for signal in signals:
                if signal["code"] not in seen:
                    combined.append(signal)
                    seen.add(signal["code"])
        if risk:
            label = localized_text(NO_SUSPICIOUS_LINK, language)
            combined.insert(
                0,
                {
                    "code": "suspicious_link",
                    "severity": "HIGH" if risk >= 31 else "MEDIUM",
                    "message": label,
                },
            )
        return risk, combined

    @staticmethod
    def _format_result(
        score: int,
        language: str,
        signals: list[dict],
        suspicious_phrases: list[str],
        method: str,
    ) -> dict:
        assessment = localized_assessment(score, language)
        reasons = list(dict.fromkeys(signal["message"] for signal in signals))
        if not reasons:
            reasons = [localized_text(NO_MESSAGE_RISK, language)]
        return {
            "success": True,
            "language": language,
            "analysisMethod": method,
            "riskLevel": assessment["riskLevel"],
            "riskScore": max(0, min(100, int(score))),
            "summary": assessment["summary"],
            "reasons": reasons,
            "suspiciousPhrases": suspicious_phrases,
            "warningSigns": [
                {key: value for key, value in signal.items() if key != "points"}
                for signal in signals
            ],
            "recommendations": assessment["recommendations"],
        }
