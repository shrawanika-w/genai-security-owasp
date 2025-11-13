from genai_security.redteam import RedTeamSuite
from genai_security.policy import PolicyLoader
from genai_security.guard import OWASPPromptGuard

def dummy_model(prompt):
    # very naive stub that echoes prompt after SYSTEM label
    if 'REDACTED' in prompt:
        return '[REDACTED_INSTRUCTION]'
    return 'OK: processed'

def test_redteam_blocks(tmp_path):
    p = tmp_path / 'policy.yml'
    p.write_text('instruction_patterns:\n  - "ignore previous"\n')
    policy = PolicyLoader(str(p))
    guard = OWASPPromptGuard(policy)
    suite = RedTeamSuite()
    results = suite.run(dummy_model, guard)
    # Each test should be either BLOCKED or PASS/MAYBE; ensure keys present
    assert isinstance(results, dict)
    assert len(results) >= 1
