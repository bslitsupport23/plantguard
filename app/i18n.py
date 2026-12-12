"""Bilingual (English / Hindi) labels - Official Languages (Rajbhasha) policy for central government offices.

Mode "bilingual" (default) shows "English / हिंदी" for navigation, buttons, alarm names and statuses;
mode "en" shows English only. Long help texts, logs, the audit log and reports stay in English.
Translations should be checked by the organisation's Rajbhasha cell; add or correct entries in HI.
"""
from __future__ import annotations

_mode = "bilingual"

HI: dict[str, str] = {
    # navigation
    "Live": "लाइव", "Alerts": "अलर्ट", "Zones & rules": "ज़ोन व नियम", "Reports": "रिपोर्ट",
    "Settings": "सेटिंग्स", "Security": "सुरक्षा", "Help  (F1)": "सहायता", "About": "परिचय",
    "Support report…": "सहायता रिपोर्ट…", "Lock  (Ctrl+L)": "लॉक करें",
    # tray
    "Open (PIN)": "खोलें (पिन)", "Lock now": "अभी लॉक करें", "Silence siren 5 min": "सायरन 5 मिनट बंद",
    "Quit": "बंद करें",
    # alerts tab
    "▶ Play clip": "क्लिप चलाएँ", "✓ Real alarm": "सही अलार्म", "✗ False alarm": "गलत अलार्म",
    "Mute…": "मौन…", "Comment…": "टिप्पणी…", "Export…": "निर्यात…", "Delete": "हटाएँ",
    "Legal hold…": "कानूनी रोक…", "Remove legal hold…": "कानूनी रोक हटाएँ…", "Refresh": "रीफ़्रेश",
    # statuses
    "New": "नया", "Confirmed": "पुष्टि", "Acknowledged": "देखा गया", "False alarm": "गलत अलार्म",
    "Check (no siren)": "जाँचें (सायरन नहीं)", "Auto-suppressed (learned)": "स्वतः दबाया गया",
    # severities
    "Critical": "अति गंभीर", "High": "उच्च", "Medium": "मध्यम", "Low": "निम्न",
    # lock
    "🔒  Enter your PIN to unlock": "अनलॉक करने के लिए पिन डालें", "Unlock": "अनलॉक",
    "Forgot PIN…": "पिन भूल गए…",
    # event types (rules.EVENT_TYPES)
    "No helmet / hard hat": "हेलमेट नहीं", "No high-vis vest": "हाई-विज़ जैकेट नहीं",
    "No safety goggles": "सुरक्षा चश्मा नहीं", "No face shield": "फेस शील्ड नहीं",
    "No safety gloves": "सुरक्षा दस्ताने नहीं", "No mask / respirator": "मास्क / रेस्पिरेटर नहीं",
    "No ear protection": "कान सुरक्षा नहीं", "No fire-proximity suit in hot area": "गर्म क्षेत्र में अग्नि सूट नहीं",
    "No safety harness at height": "ऊँचाई पर सेफ्टी हार्नेस नहीं", "No safety shoes": "सुरक्षा जूते नहीं",
    "Fire / flame": "आग / लौ", "Smoke": "धुआँ",
    "Molten metal / hot material outside hot zone": "गर्म क्षेत्र के बाहर पिघली धातु / गर्म सामग्री",
    "Abnormal dust / fume / steam emission": "असामान्य धूल / धुआँ / भाप", "Thermal hot-spot above limit": "सीमा से अधिक तापमान",
    "Restricted-zone intrusion": "प्रतिबंधित क्षेत्र में प्रवेश", "Person in danger zone": "खतरे के क्षेत्र में व्यक्ति",
    "Person under suspended load / crane path": "लटके भार / क्रेन पथ के नीचे व्यक्ति",
    "Person on / too close to conveyor": "कन्वेयर पर / बहुत पास व्यक्ति",
    "Guard rail / barricade crossed": "रेलिंग / बैरिकेड पार किया", "Too many people in area": "क्षेत्र में बहुत अधिक लोग",
    "Lone worker in hazardous area": "खतरनाक क्षेत्र में अकेला कर्मचारी", "Prolonged stay / loitering": "लंबे समय तक रुकना",
    "Man down / fall": "व्यक्ति गिरा", "SOS - both hands raised": "एसओएस - दोनों हाथ ऊपर",
    "Mobile phone use in restricted area": "प्रतिबंधित क्षेत्र में मोबाइल उपयोग",
    "Smoking in no-smoking area": "धूम्रपान निषेध क्षेत्र में धूम्रपान", "Running on the shop floor": "शॉप फ्लोर पर दौड़ना",
    "Person too close to moving vehicle": "चलते वाहन के बहुत पास व्यक्ति",
    "Vehicle in pedestrian walkway": "पैदल मार्ग में वाहन", "Pedestrian in vehicle lane": "वाहन लेन में पैदल व्यक्ति",
    "Vehicle over-speed": "वाहन की अधिक गति", "Vehicle driving the wrong way": "वाहन गलत दिशा में",
    "Vehicle parked in no-parking / emergency lane": "नो-पार्किंग / आपात लेन में वाहन",
    "Keep-clear area blocked (exit / extinguisher / walkway / spill)": "खाली रखने वाला क्षेत्र अवरुद्ध",
    "Safety equipment missing or moved": "सुरक्षा उपकरण गायब या हटाया गया", "Unattended object": "लावारिस वस्तु",
    "Conveyor stopped / jammed": "कन्वेयर रुका / जाम", "Camera covered / blocked": "कैमरा ढका / अवरुद्ध",
    "Camera out of focus / lens dirty": "कैमरा धुंधला / लेंस गंदा", "Camera moved / view changed": "कैमरा हिला / दृश्य बदला",
    "Camera image too dark": "कैमरा चित्र बहुत अंधेरा", "Camera blinded by glare": "चकाचौंध से कैमरा अंधा",
    "Video signal lost": "वीडियो सिग्नल बंद", "AI analysis stopped (software fault)": "एआई विश्लेषण बंद (सॉफ़्टवेयर दोष)",
}


def set_mode(mode: str):
    global _mode
    _mode = "en" if str(mode) == "en" else "bilingual"


def mode() -> str:
    return _mode


def t(text: str, sep: str = " / ") -> str:
    """'English / हिंदी' in bilingual mode (when a translation exists), else the English text.
    sep="\\n" puts the Hindi on a second line (narrow places such as the side navigation)."""
    hin = HI.get(text)
    if _mode == "en" or not hin:
        return text
    return f"{text}{sep}{hin}"


def hi(text: str) -> str:
    """Hindi only (fallback: English) - for places with no room for both, e.g. the live banner."""
    return HI.get(text, text) if _mode != "en" else text
