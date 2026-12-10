"""Prepare only the role's forwarding footprint; preserve site trust settings."""
import re
from ansible.errors import AnsibleFilterError

_BLOCK = re.compile(r"(?ms)^# BEGIN ANSIBLE RHEL8 STIG REMOTE LOGGING\n.*?^# END ANSIBLE RHEL8 STIG REMOTE LOGGING\n?")
_TOKEN = re.compile(r'\s+|\#[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[\w.$/:-]+|.', re.S)


def _tokens(text):
    result = []
    for match in _TOKEN.finditer(text):
        value = match.group()
        if value.isspace() or value.startswith(("#", "/*")):
            continue
        result.append((value, match.start(), match.end()))
    return result


def _value(token):
    if token.startswith(('"', "'")):
        return re.sub(r'\\(.)', r'\1', token[1:-1])
    return token


def prepare_remote_config(text, server, ca_file="", authenticate=False, expanded=None):
    """Return retained text and whether existing trust matches the request.

    RHEL 8's rsyslog has a shared CA setting. Never replace a site's trust for
    other actions: reuse an identical literal setting or fail before writing.
    The optional native expanded configuration includes all active include files.
    """
    retained = _BLOCK.sub("", text)
    # The old role emitted wildcard forwarding lines. Match the same server
    # across ports so changing its TLS port cannot leave plaintext delivery.
    legacy = re.compile(r"(?m)^[ \t]*\*\.\*[ \t]+@{1,2}" + re.escape(str(server))
                        + r":[0-9]+[ \t]*(?:;[^\n]*)?$\n?")
    retained = legacy.sub("", retained)
    values = []
    trust_source = retained if expanded is None else _BLOCK.sub("", expanded)
    tokens = _tokens(trust_source)
    index = 0
    while index < len(tokens):
        value, start, end = tokens[index]
        if value.lower() == "$defaultnetstreamdrivercafile":
            if index + 1 >= len(tokens) or "\n" in trust_source[end:tokens[index + 1][1]]:
                raise AnsibleFilterError("A legacy rsyslog CA setting has no literal path")
            values.append(_value(tokens[index + 1][0]))
        elif value.lower() == "global" and index + 1 < len(tokens) and tokens[index + 1][0] == "(":
            depth = 1
            cursor = index + 2
            while cursor < len(tokens) and depth:
                word = tokens[cursor][0]
                if word == "(":
                    depth += 1
                elif word == ")":
                    depth -= 1
                elif word.lower() == "defaultnetstreamdrivercafile":
                    if cursor + 2 >= len(tokens) or tokens[cursor + 1][0] != "=" or not tokens[cursor + 2][0].startswith(('"', "'")):
                        raise AnsibleFilterError("The existing rsyslog CA setting must be a literal path")
                    values.append(_value(tokens[cursor + 2][0]))
                cursor += 1
            index = cursor - 1
        index += 1
    if authenticate and any(value != ca_file for value in values):
        raise AnsibleFilterError("RHEL 8 rsyslog shares its CA trust across actions. Configure rhel8stig_remotelog_ca_file to match the existing CA bundle, or reconcile site trust before applying this control.")
    return {"content": retained.rstrip(), "has_ca": bool(values)}


class FilterModule:
    def filters(self):
        return {"rhel8stig_rsyslog_remote_config": prepare_remote_config}
