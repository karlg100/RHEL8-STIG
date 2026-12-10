"""Insert the crypto-policy include into the active BIND options block."""
from ansible.errors import AnsibleFilterError

POLICY = "/etc/crypto-policies/back-ends/bind.config"


def _tokens(text):
    """Tokenize enough BIND syntax to skip comments and quoted braces safely."""
    i = 0
    while i < len(text):
        if text[i].isspace():
            i += 1
        elif text[i] == "#" or text.startswith("//", i):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end + 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                raise AnsibleFilterError("Unterminated BIND configuration comment")
            i = end + 2
        elif text[i] == '"':
            start = i
            i += 1
            value = []
            while i < len(text) and text[i] != '"':
                if text[i] == "\\":
                    i += 1
                if i >= len(text):
                    raise AnsibleFilterError("Unterminated BIND quoted string")
                value.append(text[i])
                i += 1
            if i >= len(text):
                raise AnsibleFilterError("Unterminated BIND quoted string")
            i += 1
            yield "string", "".join(value), start, i
        elif text[i] in "{};":
            yield "punctuation", text[i], i, i + 1
            i += 1
        else:
            start = i
            while i < len(text) and not text[i].isspace() and text[i] not in '{};"#':
                if text.startswith(("//", "/*"), i):
                    break
                i += 1
            yield "word", text[start:i], start, i


def bind_crypto_policy(text):
    tokens = list(_tokens(text))
    depth = 0
    openings = []
    for index, token in enumerate(tokens):
        kind, value, _, _ = token
        statement_start = index == 0 or tokens[index - 1][:2] in (("punctuation", ";"), ("punctuation", "}"))
        if kind == "word" and value == "options" and depth == 0 and statement_start:
            if index + 1 < len(tokens) and tokens[index + 1][:2] == ("punctuation", "{"):
                openings.append(index + 1)
        if kind == "punctuation" and value == "{":
            depth += 1
        elif kind == "punctuation" and value == "}":
            depth -= 1
    if len(openings) != 1:
        raise AnsibleFilterError("Expected one local BIND options block; configure the include in its containing file")
    opening = openings[0]
    depth = 1
    for index in range(opening + 1, len(tokens)):
        kind, value, _, _ = tokens[index]
        if depth == 1 and kind == "word" and value == "include":
            if (index + 2 < len(tokens)
                    and tokens[index + 1][:2] == ("string", POLICY)
                    and tokens[index + 2][:2] == ("punctuation", ";")):
                return text
        if kind == "punctuation" and value == "{":
            depth += 1
        elif kind == "punctuation" and value == "}":
            depth -= 1
            if depth == 0:
                position = tokens[opening][3]
                return text[:position] + '\n    include "' + POLICY + '";' + text[position:]
    raise AnsibleFilterError("Unterminated BIND options block")


class FilterModule:
    def filters(self):
        return {"rhel8stig_bind_crypto_policy": bind_crypto_policy}
