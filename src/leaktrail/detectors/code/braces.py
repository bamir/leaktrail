"""Statements of the languages that put blocks in braces: JavaScript, Java and C#."""

from collections.abc import Sequence

from leaktrail.detectors.code.engine import ASSIGNMENTS, Reader, Scope, Value, split
from leaktrail.detectors.code.lexer import GROUP, NAME, SYMBOL, Token

_HEADERS = frozenset(
    "if while for foreach switch catch using lock synchronized with fixed try".split()
)
_CONDITIONAL = frozenset("if while for foreach".split())
_SKIPPED = frozenset("else do finally export unsafe".split())
_CLASSES = frozenset(
    "class interface enum struct record namespace module trait".split()
)
# After one of these words, a { is part of an expression.
_STARTS_VALUE = frozenset("return throw new await yield default typeof import".split())


class BraceReader(Reader):
    lambda_symbol = "=>"
    has_expression_bodies = False  # string Name(int a) => ...;

    def statement(self, tokens: Sequence[Token], index: int) -> int:
        token = tokens[index]
        if token.kind == SYMBOL and token.value in (";", ",", ":"):
            return index + 1
        if token.is_group("{"):
            self.nested(token)
            return index + 1
        following = tokens[index + 1] if index + 1 < len(tokens) else None
        if token.kind == NAME and following is not None:
            if token.value in _HEADERS:
                if following.is_name("await"):  # for await (...)
                    following = tokens[index + 2] if index + 2 < len(tokens) else following
                    index += 1
                if following.is_group("("):
                    self.header(token.value, following)
                    if token.value in _CONDITIONAL:
                        return self.optional(tokens, index + 2)
                    return index + 2
                if token.value in ("using", "synchronized", "try"):
                    return index + 1
            elif token.value in _SKIPPED and not following.is_symbol("=", ".", ":"):
                if token.value == "else":
                    return self.optional(tokens, index + 1)
                return index + 1
            elif token.value in ("case", "default"):
                return self._case(tokens, index)
        return self._long_statement(tokens, index)

    def _case(self, tokens: Sequence[Token], index: int) -> int:
        for end in range(index, len(tokens)):
            if tokens[end].is_symbol(":", "->", "=>"):
                if end > index + 1:
                    self.expression(tokens[index + 1 : end])
                return end + 1
            if tokens[end].is_symbol(";") or tokens[end].is_group("{"):
                break  # export default {...}
        return self._long_statement(tokens, index)

    def _long_statement(self, tokens: Sequence[Token], start: int) -> int:
        """Read a definition or an expression."""
        is_value = is_class = has_colon = False
        call = -1  # where the parameters are, if this defines a function
        end = start
        while end < len(tokens):
            token = tokens[end]
            if token.is_symbol(";") or end > start and self.ends_before(tokens, end):
                break
            if token.kind == SYMBOL:
                if token.value == self.lambda_symbol and not is_value and (
                    call >= 0 and self.has_expression_bodies
                ):
                    end = self._statement_end(tokens, end + 1)
                    self.function(tokens[start:call], tokens[call], tokens[call + 2 : end])
                    return end
                if token.value in ASSIGNMENTS or token.value in ("=>", "->", "?"):
                    is_value = True
                elif token.value == ":":
                    has_colon = True
            elif token.kind == NAME:
                if token.value in _STARTS_VALUE:
                    is_value = True
                elif token.value in _CLASSES and not is_value:
                    after = tokens[end + 1] if end + 1 < len(tokens) else None
                    is_class |= after is not None and after.kind == NAME or (
                        token.value == "class")
            elif token.is_group("(") and not has_colon and end > start and (
                tokens[end - 1].kind == NAME or tokens[end - 1].is_symbol("*")
            ):
                if not is_value:
                    call = end
            elif token.is_group("{") and end > start and (
                tokens[end - 1].is_name("const", "let", "var")
            ):
                is_value = True  # const {a, b} = c
            elif token.is_group("{") and not is_value:
                if is_class:
                    self.class_body(tokens[start:end], token)
                    return end + 1
                if call >= 0:
                    self.function(tokens[start:call], tokens[call], token.parts)
                    return end + 1
                if not has_colon:
                    self.nested(token)
                    return end + 1
            end += 1
        self._simple(tokens[start:end])
        return end

    def _statement_end(self, tokens: Sequence[Token], end: int) -> int:
        while end < len(tokens) and not tokens[end].is_symbol(";"):
            end += 1
        return end

    def ends_before(self, tokens: Sequence[Token], index: int) -> bool:
        """Whether a line break ends the statement before this token."""
        return False

    def _simple(self, tokens: Sequence[Token]) -> None:
        if not tokens:
            return
        if tokens[0].is_name("return"):
            for part in split(tokens[1:], ","):
                self.returned(self.assignment(part), tokens[0].start)
            return
        for part in split(tokens, ","):
            if self.is_typed_first and len(part) > 1 and part[-2].kind == NAME and (
                part[-1].kind == NAME and part[-2].value in self.spec.types
            ):  # private Random random;
                path = self.spec.types[part[-2].value]
                self.bind(part[-1].value, 0, path, part[-1].start)
            else:
                self.assignment(part)

    def header(self, word: str, group: Token) -> None:
        """Read the part in brackets after if, for and similar words."""
        parts = group.parts
        if word in ("for", "foreach"):
            for index, token in enumerate(parts):
                if index and (token.is_name("in", "of") or token.is_symbol(":")):
                    value = self.expression(parts[index + 1 :])
                    if not token.is_name("in") or word == "foreach":
                        value.path = ""
                        value.keys = {}
                        self.assign(parts[:index], value, "=")
                    return
        self.block(parts)

    def class_body(self, before: Sequence[Token], group: Token) -> None:
        self.body(group.parts, group.start, Scope(self.scope))

    def function(
        self, before: Sequence[Token], parameters: Token, body: Sequence[Token]
    ) -> None:
        """Read a function. Its name and everything in front of that come first."""
        name = before[-1].value if before and before[-1].kind == NAME else ""
        scope = Scope(self.scope, name)
        is_input = self.gets_input(before, scope)
        self.parameters(parameters, scope, is_input)
        self.body(body, parameters.start, scope)

    def gets_input(self, before: Sequence[Token], scope: Scope) -> bool:
        """Whether the parameters come from a request, judging by annotations."""
        return False

    # Functions inside expressions

    def primary(self, tokens: Sequence[Token], index: int) -> tuple[Value, int]:
        token = tokens[index]
        if token.is_name("async", "static") and index + 1 < len(tokens) and (
            tokens[index + 1].kind == NAME or tokens[index + 1].is_group("(")
            and self._arrow_after(tokens, index + 2) >= 0
        ):
            index += 1
            token = tokens[index]
        if token.is_name("function", "delegate"):
            for at in range(index + 1, min(index + 4, len(tokens))):
                if tokens[at].is_group("{"):  # delegate {...} in C#
                    return self.function_value(None, tokens, at)
                if tokens[at].is_group("("):
                    body = at + 1
                    while body < len(tokens) and not tokens[body].is_group("{"):
                        body += 1
                    return self.function_value(tokens[at], tokens, body)
        elif token.is_name("class") and self.lambda_symbol == "=>":
            for at in range(index + 1, len(tokens)):
                if tokens[at].is_group("{"):
                    self.class_body(tokens[index:at], tokens[at])
                    return Value(), at + 1
        elif token.is_group("("):
            if (at := self._arrow_after(tokens, index + 1)) >= 0:
                return self.function_value(token, tokens, at + 1)
        elif token.kind == NAME and index + 1 < len(tokens) and (
            tokens[index + 1].is_symbol(self.lambda_symbol)
        ):
            parameters = Token(GROUP, "(", token.start, parts=[token])
            return self.function_value(parameters, tokens, index + 2)
        return super().primary(tokens, index)

    def _arrow_after(self, tokens: Sequence[Token], index: int) -> int:
        """Where => is, if the brackets before this hold parameters. Or -1."""
        if index < len(tokens):
            if tokens[index].is_symbol(self.lambda_symbol):
                return index
            if tokens[index].is_symbol(":") and self.lambda_symbol == "=>":
                for at in range(index + 1, min(index + 9, len(tokens))):
                    if tokens[at].is_symbol("=>"):
                        return at
                    if tokens[at].kind == SYMBOL and tokens[at].value not in ("|", ".", "&"):
                        break
        return -1

    def entry(self, part: Sequence[Token]) -> Value:
        for index, token in enumerate(part[:6]):
            if token.kind == SYMBOL and token.value not in ("*", "@"):
                break
            if token.is_group("(") and index and part[-1].is_group("{"):
                if part[index - 1].kind == NAME and not any(
                    before.is_name("new", "function") for before in part[:index]
                ):
                    self.function(part[:index], token, part[-1].parts)
                    return Value()
        return self.assignment(part)
