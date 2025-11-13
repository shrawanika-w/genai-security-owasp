import datetime, hashlib, json, os

class AuditLogger:
    def __init__(self, path='audit.log'):
        self.path = path
        # ensure directory exists
        os.makedirs(os.path.dirname(self.path) or '.', exist_ok=True)

    def _hash(self, s: str) -> str:
        return hashlib.sha256(s.encode('utf-8')).hexdigest()

    def record_prompt(self, *, service: str, user: str, prompt_text: str, metadata: dict=None):
        entry = {
            'ts': datetime.datetime.utcnow().isoformat()+'Z',
            'service': service,
            'user': user,
            'prompt_hash': self._hash(prompt_text),
            'metadata': metadata or {}
        }
        with open(self.path, 'a') as f:
            f.write(json.dumps(entry) + '\n')

    def record_quarantine(self, *, service: str, user: str, original_text: str, reason: str):
        entry = {
            'ts': datetime.datetime.utcnow().isoformat()+'Z',
            'service': service,
            'user': user,
            'quarantine_hash': self._hash(original_text),
            'reason': reason
        }
        with open(self.path, 'a') as f:
            f.write(json.dumps(entry) + '\n')
