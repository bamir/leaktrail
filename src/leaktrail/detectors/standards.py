"""Names that other security tools and audits use for the same kinds of problems.

The groups are those of https://owasp.org/Top10/2025/, which lists the CWE
numbers that belong to each. A number that is not in any list, but whose direct
parent in CWE is, goes with its parent.
"""

_GROUPS = {
    "A01:2025 Broken Access Control": (22, 352, 548, 601, 668, 732, 918),
    "A02:2025 Security Misconfiguration": (489, 611, 942, 1004),
    "A04:2025 Cryptographic Failures": (319, 322, 327, 338, 347, 916),
    # 943 belongs to 74, and 1336 to 94.
    "A05:2025 Injection": (74, 78, 79, 89, 90, 93, 94, 95, 98, 643, 943, 1336),
    # 250 belongs to 269.
    "A06:2025 Insecure Design": (250, 269, 311, 434, 522, 693),
    "A07:2025 Authentication Failures": (295, 1393),
    "A08:2025 Software or Data Integrity Failures": (353, 494, 502, 829, 915),
}
_GROUP_OF = {number: group for group, numbers in _GROUPS.items() for number in numbers}


def owasp(cwe: int) -> str | None:
    """The group in the OWASP Top 10 of 2025, or None if it is not in one."""
    return _GROUP_OF.get(cwe)
