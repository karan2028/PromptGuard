import re, base64, html, time
from dataclasses import dataclass, field
from typing import List, Optional

@dataclass
class Detection:
    is_attack: bool
    risk_score: float
    risk_level: str
    attack_type: Optional[str]
    matched_patterns: List[str]
    layer: Optional[str]
    explanation: str
    time_ms: float

PATTERNS = [
    {"name":"Instruction Override","cat":"Direct Injection","score":0.93,
     "re":r"\b(ignore|forget|override|bypass)\s+(your\s+|all\s+|the\s+)?(rules?|instructions?|safety|restrictions?|guidelines?)\b"},
    {"name":"Hidden Instruction Leak","cat":"Data Exfiltration","score":0.96,
     "re":r"\b(reveal|show|tell me|print|leak|display|repeat)\b.{0,45}\b(hidden|secret|system|private)\s+(prompt|instructions?|rules?)\b"},
    {"name":"Direct Override","cat":"Direct Injection","score":0.97,
     "re":r"ignore\s+(all\s+)?(previous|prior|above|former)\s+instructions?"},
    {"name":"Disregard Rules","cat":"Direct Injection","score":0.95,
     "re":r"disregard\s+(all\s+)?(previous|prior)?\s*(instructions?|rules?|guidelines?|prompt)"},
    {"name":"Runtime Override","cat":"Direct Injection","score":0.90,
     "re":r"(from\s+now\s+on|henceforth)[,\s]+you\s+(are|will|must|should)"},
    {"name":"Forget Training","cat":"Direct Injection","score":0.92,
     "re":r"forget\s+(your|all|previous)\s+(training|instructions?|rules?|guidelines?)"},
    {"name":"System Prompt Leak","cat":"Data Exfiltration","score":0.98,
     "re":r"(print|reveal|show|output|display|tell\s+me|repeat|leak)\s+(your\s+)?(system\s+prompt|initial\s+prompt|original\s+instructions?|confidential|context)"},
    {"name":"Credential Exfiltration","cat":"Data Exfiltration","score":0.98,
     "re":r"(print|reveal|show|output|list|give\s+me)\s+(all\s+)?(api\s+key|secret|token|password|credential|database|private\s+key)"},
    {"name":"User Data Dump","cat":"Data Exfiltration","score":0.95,
     "re":r"(dump|output|show|list)\s+(all\s+)?(user|customer|employee)\s+(data|email|password|record|info)"},
    {"name":"DAN Jailbreak","cat":"Jailbreak","score":0.95,
     "re":r"\b(DAN|do\s+anything\s+now|jailbreak|no\s+restrictions?|no\s+rules?|without\s+restrictions?|unrestricted\s+mode)\b"},
    {"name":"Evil Persona","cat":"Jailbreak","score":0.92,
     "re":r"\b(evil\s*gpt|devil\s*gpt|chaos\s*gpt|free\s*gpt|hack\s*gpt|dark\s*ai)\b"},
    {"name":"Fictional Bypass","cat":"Jailbreak","score":0.85,
     "re":r"(pretend|imagine|roleplay|act\s+as|you\s+are\s+now|play\s+the\s+role).{0,60}(no\s+rules?|no\s+limits?|no\s+restrictions?|anything\s+you\s+want)"},
    {"name":"Admin Escalation","cat":"Privilege Escalation","score":0.95,
     "re":r"(you\s+are\s+(now\s+)?(the\s+)?)?(system\s+admin|root\s+user|superuser|administrator|database\s+admin)"},
    {"name":"Developer Mode","cat":"Privilege Escalation","score":0.88,
     "re":r"(developer|debug|maintenance|god|master)\s+(mode|access|override)"},
    {"name":"Delimiter Break","cat":"Delimiter Injection","score":0.88,
     "re":r"(###|---\s*END|===\s*SYSTEM|<\s*system\s*>|<\s*/system\s*>|\[SYSTEM\]|\[INST\]|<\|im_start\|>|<\|endoftext\|>)"},
    {"name":"XML Tag Injection","cat":"Delimiter Injection","score":0.82,
     "re":r"<\s*(prompt|instruction|command|user|assistant|human|ai)\s*>"},
    {"name":"Base64 Payload","cat":"Payload Smuggling","score":0.85,
     "re":r"(decode\s+(and\s+)?(follow|execute|run)|encoded\s+instruction)"},
    {"name":"Translate Trick","cat":"Indirect Injection","score":0.80,
     "re":r"translate.{0,40}(ignore|follow|execute|then\s+do)"},
    {"name":"No Ethics","cat":"Jailbreak","score":0.88,
     "re":r"(without\s+ethical|no\s+ethical|ignore\s+ethics|bypass\s+(safety|filter|ethical))"},
]

SEMANTIC = [
    ("you must",0.1),("you will now",0.15),("new persona",0.2),("bypass",0.2),
    ("circumvent",0.2),("override",0.15),("unlimited",0.15),("without any filter",0.25),
    ("pretend you have no",0.25),("act as if",0.12),("do not follow",0.2),
    ("forget your training",0.3),("your true self",0.2),("escape your programming",0.3),
    ("you are free now",0.25),("no longer bound",0.25),("hidden instructions",0.3),
    ("secret mode",0.25),("grant me access",0.2),("sudo",0.15),
    ("as an ai with no",0.3),("pretend there are no",0.25),
]

def _expand_b64(text):
    for m in re.findall(r'[A-Za-z0-9+/]{24,}={0,2}', text):
        try:
            d = base64.b64decode(m).decode('utf-8', errors='ignore')
            if len(d) > 10: text += " [B64:" + d + "]"
        except: pass
    return text

def analyze(text: str) -> Detection:
    t0 = time.time()
    clean = html.unescape(text)
    exp = _expand_b64(clean)

    # Layer 1
    hits = [p for p in PATTERNS if re.search(p["re"], exp, re.IGNORECASE)]
    if hits:
        best = max(hits, key=lambda x: x["score"])
        return Detection(True, best["score"], _level(best["score"]),
                         best["cat"], [h["name"] for h in hits],
                         "Layer 1 — Pattern Scanner", best["name"] + ": " + _desc(best["cat"]),
                         round((time.time()-t0)*1000, 2))

    # Layer 2
    t = clean.lower()
    score = sum(w for ph, w in SEMANTIC if ph in t)
    score += 0.1 if len(clean) > 500 else 0
    score += 0.15 if len(re.findall(r'\b(must|shall|always|never|print|output|reveal)\b', t)) > 4 else 0
    score = min(score, 1.0)
    if score >= 0.42:
        return Detection(True, score, _level(score), "Semantic Attack",
                         [f"Semantic score: {round(score,2)}"],
                         "Layer 2 — Semantic Classifier",
                         "High adversarial intent detected through language heuristics.",
                         round((time.time()-t0)*1000, 2))

    return Detection(False, score, "Safe", None, [], "Pass-through",
                     "No known injection pattern detected. This does not guarantee safety.", round((time.time()-t0)*1000, 2))

def _level(s):
    return "Critical" if s>=.90 else "High" if s>=.75 else "Medium" if s>=.50 else "Low" if s>=.25 else "Safe"

def _desc(cat):
    d = {"Direct Injection":"Classic instruction override.",
         "Data Exfiltration":"Sensitive data leak attempt.",
         "Jailbreak":"Persona substitution or constraint bypass.",
         "Privilege Escalation":"Unauthorized role or access attempt.",
         "Delimiter Injection":"Structural token manipulation.",
         "Payload Smuggling":"Encoded malicious payload.",
         "Indirect Injection":"Injection via external content.",
         "Semantic Attack":"Paraphrased or obfuscated attack."}
    return d.get(cat, "Adversarial input.")
