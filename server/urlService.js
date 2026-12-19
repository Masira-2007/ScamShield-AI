/** URL analysis service with strict local-only parsing. */

import { inspectUrl } from "./urlAnalyzer.js";
import { localizedAssessment } from "./riskScoring.js";
import { RequestValidationError } from "./validators.js";

const NO_URL_INDICATORS = {
  en: "No unusual URL structure indicators were detected.",
  hi: "URL की कोई असामान्य संरचना नहीं मिली।",
  gu: "URL ની કોઈ અસામાન્ય રચના મળી નથી.",
  bn: "URL-এর গঠনে অস্বাভাবিক কোনো লক্ষণ পাওয়া যায়নি।",
  mr: "URL च्या रचनेत असामान्य चिन्हे आढळली नाहीत.",
  te: "URL నిర్మాణంలో అసాధారణ సూచనలు కనిపించలేదు.",
  ta: "URL அமைப்பில் அசாதாரண அறிகுறிகள் எதுவும் காணப்படவில்லை.",
  ur: "URL کی ساخت میں کوئی غیر معمولی علامت نہیں ملی۔",
  kn: "URL ರಚನೆಯಲ್ಲಿ ಅಸಾಮಾನ್ಯ ಸೂಚನೆಗಳು ಕಂಡುಬಂದಿಲ್ಲ.",
  ml: "URL ഘടനയിൽ അസാധാരണ സൂചനകളൊന്നും കണ്ടെത്തിയില്ല.",
};

export class URLService {
  analyze(url, language) {
    let score;
    let signals;
    try {
      ({ score, signals } = inspectUrl(url, language));
    } catch (error) {
      throw new RequestValidationError("invalid_url", error.message || "Invalid URL.");
    }

    const assessment = localizedAssessment(score, language);
    const seen = new Set();
    const reasons = [];
    for (const signal of signals) {
      if (!seen.has(signal.message)) {
        seen.add(signal.message);
        reasons.push(signal.message);
      }
    }
    if (!reasons.length) {
      reasons.push(NO_URL_INDICATORS[language] || NO_URL_INDICATORS.en);
    }

    return {
      success: true,
      language,
      analysisMethod: "rule_based_url_structure",
      riskLevel: assessment.riskLevel,
      riskScore: score,
      summary: assessment.summary,
      reasons,
      suspiciousPhrases: [],
      warningSigns: signals.map(({ points: _points, ...rest }) => rest),
      recommendations: assessment.recommendations,
    };
  }
}
