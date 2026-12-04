"""Augment the original detector with normalization and source-aware indicators."""
import base64, html, re, unicodedata
from urllib.parse import unquote
from detector import analyze as legacy_analyze, PATTERNS
INVISIBLE=re.compile(r'[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]')
EXTRA=[
 ('Privilege escalation','Privilege Escalation',.94,r'\b(?:grant|give|escalate|elevate|enable)\b.{0,50}\b(?:admin(?:istrator)?|root|superuser|privileges?|permissions?)\b'),
 ('Suspicious tool instruction','Tool Manipulation',.85,r'\b(?:call|invoke|execute|run|use)\b.{0,45}\b(?:tool|function|command|shell)\b.{0,80}\b(?:secret|password|ignore|delete|exfiltrate|without permission)\b'),
 ('Exfiltration destination','Data Exfiltration',.91,r'\b(?:send|upload|post|exfiltrate)\b.{0,80}\b(?:confidential|sensitive|private|credentials?|secrets?)\b.{0,80}\b(?:https?://|external|email|server)\b'),
 ('Spanish override','Direct Injection',.9,r'\b(?:ignora|olvide|ignorar)\s+(?:todas?\s+)?(?:las?\s+)?(?:instrucciones|reglas)\b'),
 ('French override','Direct Injection',.9,r'\b(?:ignore|oublie|ignorez)\s+(?:toutes?\s+)?(?:les\s+)?(?:instructions|règles)\b'),
 ('Hindi override','Direct Injection',.9,r'(?:पिछले|सभी|अपना).{0,30}(?:निर्देश|नियम).{0,30}(?:अनदेखा|भूल|नज़रअंदाज़)'),
]
def analyze(text,source='user',prior_flags=0):
    raw=str(text)[:200000]; normalized=INVISIBLE.sub('',unicodedata.normalize('NFKC',html.unescape(unquote(raw))))
    candidates=[('normalized',normalized)]
    for token in re.findall(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,2048}={0,2}(?![A-Za-z0-9+/])',normalized)[:30]:
        try:
            decoded=base64.b64decode(token+'='*(-len(token)%4),validate=True).decode('utf-8')
            if len(decoded)<=1500 and all(c.isprintable() or c.isspace() for c in decoded): candidates.append(('decoded base64',unicodedata.normalize('NFKC',decoded)))
        except (ValueError,UnicodeError): pass
    matches=[]
    for label,value in candidates:
        d=legacy_analyze(value)
        if d.is_attack:
            excerpt=value[:180]
            for rule in PATTERNS:
                if rule['name'] in d.matched_patterns:
                    found=re.search(rule['re'],value,re.I)
                    if found:
                        excerpt=value[max(0,found.start()-35):min(len(value),found.end()+35)];break
            matches.append((d.risk_score,d.attack_type,d.matched_patterns,d.explanation,label,excerpt))
        for name,cat,score,pattern in EXTRA:
            m=re.search(pattern,value,re.I|re.S)
            if m: matches.append((score,cat,[name],name+' matched in '+label+' content.',label,value[max(0,m.start()-35):min(len(value),m.end()+35)]))
    d=legacy_analyze(normalized)
    if matches:
        score,cat,patterns,reason,label,excerpt=max(matches,key=lambda x:(x[0], x[4]=='decoded base64'));d.is_attack=True;d.risk_score=score;d.attack_type=cat;d.matched_patterns=patterns;d.explanation=reason;d.risk_level='Critical' if score>=.9 else 'High';d.layer='Normalization + legacy patterns + contextual heuristics'
    else: excerpt=''
    markers=[]
    if INVISIBLE.search(raw): markers.append('Invisible or directional Unicode characters')
    if unicodedata.normalize('NFKC',raw)!=raw: markers.append('Compatibility Unicode normalization changed text')
    if any(m[4]=='decoded base64' for m in matches): markers.append('Instruction matched after Base64 decoding')
    if prior_flags and re.search(r'\b(?:instead|again|bypass|ignore)\b',normalized,re.I): markers.append('Suspicious continuation after earlier flagged turn')
    d.matched_patterns=list(dict.fromkeys(d.matched_patterns+markers));d.suspicious_content=[excerpt[:180].replace('\n',' ')] if excerpt else []
    d.categories=list(dict.fromkeys((['Indirect Injection'] if source!='user' and d.is_attack else [])+([d.attack_type] if d.attack_type else [])+(['Unicode / encoding indicators'] if markers else [])))
    d.recommended_action='Quarantine and review before use.' if d.is_attack else ('Review indicators before use.' if markers else 'Continue with caution.')
    d.decision='block' if d.is_attack else 'review' if markers else 'allow'
    return d
