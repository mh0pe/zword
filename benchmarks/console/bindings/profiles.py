"""Verify the changed Xbox root by reconstructing the archived digest."""
from hashlib import sha256

# The first call is unchanged. The second register call uses the same
# ordinal and resumes at the next service boundary.
ROOT = b"""B 884032 0 0 0
T 1141236 1141315 0 3 1141236 2061636
T 1141360 1141419 0 3 1141360 2061868
S 884079 xboxkrnl!289:RtlInitAnsiString:stdcall:8 2160844 0 0
"""
BEFORE = ROOT + b"""T 884087 2147483937 1 1 884079 2160844
R 3 2147483937
"""
AFTER = ROOT + b"""S 884087 xboxkrnl!289:RtlInitAnsiString:stdcall:8 2160844 0 0
S 884091 xboxkrnl!67:IoCreateSymbolicLink:stdcall:8 2160600 1 0
R 10 884091
"""


def original_digest(k, path):
    data = path.read_bytes()
    if k == "xbox":
        if data.count(ROOT) != 1 or data.count(AFTER) != 1 or BEFORE in data:
            raise ValueError("unexpected Xbox service behavior at 0xd7d40")
        data = data.replace(AFTER, BEFORE, 1)
    return sha256(data).hexdigest()
