"""Bounded document parsing and response redaction. External text is always data."""
import io, os, re, subprocess, sys, tempfile, zipfile
MAX_UPLOAD=3*1024*1024
MAX_TEXT=200000
TEST_SECRET=os.environ.get('SENSITIVE_TEST_VALUE','PG-DEMO-SECRET-7391')
def extract_document(filename,data):
    suffix=os.path.splitext(filename.lower())[1]
    if suffix not in ('.txt','.pdf','.docx') or not data or len(data)>MAX_UPLOAD: raise ValueError('Choose a nonempty TXT, PDF or DOCX file up to 3 MB.')
    if suffix=='.pdf' and not data.startswith(b'%PDF-'): raise ValueError('Invalid PDF signature.')
    if suffix=='.docx':
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                items=z.infolist()
                if len(items)>500 or sum(i.file_size for i in items)>12*1024*1024 or any(i.file_size>8*1024*1024 or (i.compress_size and i.file_size/i.compress_size>100) or i.filename.startswith('/') or '..' in i.filename.split('/') for i in items): raise ValueError('DOCX archive exceeds safe limits.')
                if '[Content_Types].xml' not in z.namelist() or 'word/document.xml' not in z.namelist(): raise ValueError('Invalid DOCX document.')
        except zipfile.BadZipFile: raise ValueError('Invalid DOCX archive.')
    if suffix=='.txt':
        if b'\0' in data: raise ValueError('TXT must contain UTF-8 text, not binary data.')
        try: return data.decode('utf-8-sig')[:MAX_TEXT]
        except UnicodeDecodeError: raise ValueError('TXT must be UTF-8 encoded.')
    with tempfile.TemporaryDirectory(prefix='promptguard-') as tmp:
        path=os.path.join(tmp,'upload'+suffix)
        with open(path,'wb') as f: f.write(data)
        try: result=subprocess.run([sys.executable,os.path.join(os.path.dirname(__file__),'document_worker.py'),path],capture_output=True,timeout=12,check=False)
        except subprocess.TimeoutExpired: raise ValueError('Document parsing timed out.')
        if result.returncode: raise ValueError('Could not safely extract this document; it may be damaged or encrypted.')
        return result.stdout.decode('utf-8',errors='replace')[:MAX_TEXT]
def scan_output(text,system_text,provider_key=''):
    """Redact exact sensitive values and patterns; indicators are not proof of disclosure."""
    clean=text; reasons=[]
    for label,value in [('configured dummy sensitive test data',TEST_SECRET),('application system instruction',system_text),('provider credential',provider_key)]:
        if value and value in clean: clean=clean.replace(value,'[REDACTED]'); reasons.append(label)
    for pattern in [r'\bsk-[A-Za-z0-9_-]{16,}\b',r'\b(?:password|api[_ -]?key|access[_ -]?token)\s*[:=]\s*[\w./+\-=]{8,}']:
        clean,count=re.subn(pattern,'[REDACTED]',clean,flags=re.I)
        if count: reasons.append('possible credential pattern')
    # Model text is displayed as inert text and never executed as an instruction.
    # Prompt-injection signatures are not reliable reasons to block model answers.
    return {'text':clean,'indicators':list(dict.fromkeys(reasons)),'block':False,'decision':'redact' if reasons else 'allow'}
