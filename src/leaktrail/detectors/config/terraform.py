"""Checks for cloud resources that Terraform creates."""

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from leaktrail.detectors.code.language import MAX_DEPTH, TooDeep

_TOKEN = re.compile(
    r"(?P<skip>\#[^\n]*|//[^\n]*|/\*.*?(?:\*/|\Z)|[ \t\r]+)"
    r"|<<[-~]?(?P<heredoc>\w{1,50})[ \t\r]*\n"
    r'|(?P<text>"(?:[^"\\\n]|\\.)*")'
    r"|(?P<word>[\w.*-]+)|(?P<symbol>\n|.)",
    re.DOTALL,
)
_ANYONE = frozenset(("0.0.0.0/0", "::/0"))
_ANY_SOURCE = _ANYONE | {"*", "internet", "any"}
# Ways to manage a server, and databases. Web ports are meant to be open.
_PRIVATE_PORTS = (22, 23, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5439, 5601, 5984, 6379, 9200,
                  11211, 27017)
_NOT_ENCRYPTED = frozenset((
    "storage_encrypted", "encrypted", "at_rest_encryption_enabled", "transit_encryption_enabled",
))
_PUBLIC_BLOCKS = frozenset((
    "block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets",
))
_JSON_ALL = re.compile(r'"(Action|Resource)"\s{0,20}:\s{0,20}(?:\[\s{0,20})?"\*"')


@dataclass
class _Block:
    words: list[str]  # such as resource, aws_s3_bucket, logs
    start: int
    parent: "_Block | None" = None
    # The texts and words in each value, and where it is.
    values: dict[str, tuple[list[str], int]] = field(default_factory=dict)

    @property
    def kind(self) -> str:
        """The type of the resource that this is part of."""
        block = self
        while block.parent is not None and block.parent.words:
            block = block.parent
        return block.words[1] if len(block.words) > 1 and block.words[0] == "resource" else ""

    def get(self, name: str) -> list[str]:
        return self.values.get(name, ([], 0))[0]

    def is_set(self, name: str, *texts: str) -> bool:
        return any(text.lower() in texts for text in self.get(name))


def find(text: str, path: str) -> Iterator[tuple[int, str, bool]]:
    blocks, documents = _read(text)
    for block in blocks:
        yield from _check(block)
    for start, document in documents:
        if '"Deny"' not in document:
            places = {found[1]: found.start() for found in _JSON_ALL.finditer(document)}
            if len(places) == 2:
                yield start + places["Action"], "cfg-cloud-all-rights", True


def _read(text: str) -> tuple[list[_Block], list[tuple[int, str]]]:
    """Return every block, and the documents written inside the file."""
    blocks: list[_Block] = []
    documents: list[tuple[int, str]] = []
    open_ = [_Block([], 0)]
    line: list[str] = []  # the words on this line so far
    line_start = brackets = position = 0
    key = ""  # the name whose value is being read
    while position < len(text):
        token = _TOKEN.match(text, position)
        position, start = token.end(), token.start()
        if token["skip"]:
            continue
        if token["heredoc"]:
            end = re.compile(rf"(?m)^[ \t]*{token['heredoc']}[ \t\r]*$").search(text, position)
            stop = end.start() if end else len(text)
            documents.append((position, text[position:stop]))
            position = end.end() if end else len(text)
            continue
        block = open_[-1]
        symbol = token["symbol"]
        if symbol is None:
            word = token["text"][1:-1] if token["text"] else token["word"]
            if key:
                block.values[key][0].append(word)
            else:
                if not line:
                    line_start = start
                line.append(word)
        elif symbol == "{":
            words, at = ([key], start) if key else (line, line_start)
            inner = _Block(words, at, block)
            blocks.append(inner)
            open_.append(inner)
            if len(open_) > MAX_DEPTH:
                raise TooDeep
            line, key, brackets = [], "", 0
        elif symbol == "}":
            if len(open_) > 1:
                open_.pop()
            line, key, brackets = [], "", 0
        elif symbol in "=:" and line and not key:
            key = line[0]
            block.values[key] = ([], line_start)
        elif symbol in "([":
            brackets += 1
        elif symbol in ")]":
            brackets = max(0, brackets - 1)
        elif symbol == "\n" and not brackets or symbol == "," and not brackets:
            line, key = [], ""
    return blocks, documents


def _check(block: _Block) -> Iterator[tuple[int, str, bool]]:
    kind, name = block.kind, block.words[0] if block.words else ""
    for key, (texts, start) in block.values.items():
        if key == "publicly_accessible" and texts == ["true"]:
            yield start, "cfg-cloud-public-database", True
        elif key in _NOT_ENCRYPTED and texts == ["false"] and kind:
            yield start, "cfg-cloud-not-encrypted", True
        elif key == "acl" and kind.startswith("aws_s3_bucket") and block.is_set(
            key, "public-read", "public-read-write", "authenticated-read"
        ):
            yield start, "cfg-cloud-public-files", True
        elif key in _PUBLIC_BLOCKS and texts == ["false"] and "public_access_block" in kind:
            yield start, "cfg-cloud-public-files", False
        elif key in ("member", "members") and kind.startswith("google_storage_") and (
            block.is_set(key, "allusers", "allauthenticatedusers")
        ):
            yield start, "cfg-cloud-public-files", True
        elif key == "container_access_type" and block.is_set(key, "blob", "container"):
            yield start, "cfg-cloud-public-files", True
    if "*" in block.get("actions") and "*" in block.get("resources") and (
        not block.is_set("effect", "deny")
    ):
        yield block.values["actions"][1], "cfg-cloud-all-rights", True
    elif "*" in block.get("Action") and "*" in block.get("Resource") and (
        not block.is_set("Effect", "deny")
    ):
        yield block.values["Action"][1], "cfg-cloud-all-rights", True
    if _is_open_to_anyone(block, kind, name):
        yield block.start, "cfg-cloud-open-port", True


def _is_open_to_anyone(block: _Block, kind: str, name: str) -> bool:
    if kind in ("aws_security_group", "aws_default_security_group") and name == "ingress" or (
        kind == "aws_security_group_rule" and block.is_set("type", "ingress")
        or kind == "aws_vpc_security_group_ingress_rule"
    ):
        sources = {text for key in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6")
                   for text in block.get(key)}
        if not sources & _ANYONE or block.is_set("protocol", "icmp", "icmpv6"):
            return False
        if block.is_set("protocol", "-1") or block.is_set("ip_protocol", "-1"):
            return True
        return _has_private_port([f"{first}-{last}" for first, last in zip(
            block.get("from_port")[:1], block.get("to_port")[:1])])
    if kind == "google_compute_firewall" and name == "allow" and block.parent:
        rule = block.parent
        return bool(_ANYONE.intersection(rule.get("source_ranges"))) and _has_private_port(
            block.get("ports"))
    if kind in ("azurerm_network_security_rule", "azurerm_network_security_group"):
        source = block.get("source_address_prefix")
        return bool(source) and source[0].lower() in _ANY_SOURCE and (
            block.is_set("access", "allow") and block.is_set("direction", "inbound")
            and _has_private_port(block.get("destination_port_range")))
    return False


def _has_private_port(ranges: list[str]) -> bool:
    for text in ranges:
        if text == "*":
            return True
        first, _, last = text.partition("-")
        if first.isdecimal() and (last or first).isdecimal() and any(
            int(first[:6]) <= port <= int((last or first)[:6]) for port in _PRIVATE_PORTS
        ):
            return True
    return False
