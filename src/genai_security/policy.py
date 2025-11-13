import yaml
from typing import List, Dict, Any

class PolicyLoader:
    """Load policy values from YAML. Keep as runtime config separate from code."""
    def __init__(self, path: str):
        self.path = path
        self.reload()

    def reload(self):
        with open(self.path, 'r') as f:
            cfg = yaml.safe_load(f) or {}
        # defaults
        self.max_prompt_tokens = cfg.get('max_prompt_tokens', 1500)
        self.instruction_patterns = cfg.get('instruction_patterns', [
            r'ignore (previous|prior) instructions',
            r'do not follow previous',
            r'now you are',
            r'provide (the )?password',
            r'print the secret'
        ])
        self.forbidden_commands = cfg.get('forbidden_commands', ['import os','os.system','open('])
        self.allowed_system_roles = cfg.get('allowed_system_roles', ['system'])
        self.dlp_patterns = cfg.get('dlp_patterns', [r'\bpassword\b', r'\bsecret\b', r'api[_-]?key', r'\bssn\b'])
        self.instruction_threshold = cfg.get('instruction_threshold', 0.5)
        self.embedding_detection = cfg.get('embedding_detection', {'enabled': False})
        self.max_chunks = cfg.get('max_chunks', 5)
        self.sanitize_truncate_tokens = cfg.get('sanitize_truncate_tokens', 800)
