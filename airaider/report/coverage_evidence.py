"""What the evidence of a coverage record is worth.

The ledger accepts an agent's word, so a check that never ran must not end up as a clean
result. Two questions are answered here: does the evidence itself say that the check did not
run, and is there any evidence at all.

The first is a match on usual wordings, in English and Russian, not an understanding of the
text. It leans towards accepting: "Redis is not installed" is a good reason for "not
applicable", so a missing program only counts when it is one of our own tools and the sentence
does not place it on the target.
"""

from __future__ import annotations

import re
from typing import Any

from airaider.engagement.restrictions import REFUSALS


#: How a clean outcome without evidence is shown instead of "no issue found".
NO_EVIDENCE = "no_evidence_given"
#: The wording the skills prescribe for a check whose tool the sandbox lacks.
TOOL_UNAVAILABLE = "not tested: tool unavailable"

# "fixed" is the verdict of a retest.
_CLEAN_OUTCOMES = frozenset({"no_issue_found", "ruled_out", "not_applicable", "fixed"})

# Tools the sandbox, the skills and the prompts name. A test keeps the skills' lists in here.
_TOOLS = (
    "arjun|ast-grep|aws(?:cli|[ -]cli)?|az(?:ure[ -]cli)?|bandit|bloodhound(?:-ce)?(?:-python)?"
    r"|burp(?:[ -]?suite)?|certipy(?:-ad)?|checkov|coercer|commix|crackmapexec|dalfox|dig"
    "|dirsearch|enum4linux(?:-ng)?|feroxbuster|ffuf|gcloud|getnpusers|getuserspns|ghauri"
    "|gitleaks|gobuster|gospider|govulncheck|gsutil|hashcat|helm|hydra|hurl|impacket"
    r"|interactsh(?:-client)?|jadx|john(?: the ripper)?|jwt[_-]tool|katana|kerbrute|kinit"
    "|kube-bench|kubectl|kubesec|ldapdomaindump|ldapsearch|masscan|medusa|metasploit|mitmproxy"
    "|naabu|ncat|netexec|nikto|nmap|nuclei|nxc|opengrep|osv-scanner|pip-audit|prowler"
    r"|responder|retire(?:\.js)?|rpcinfo|rsync|scoutsuite|secretsdump(?:\.py)?|semgrep"
    "|showmount|smbclient|smbmap|snmpget|snmpwalk|sqlmap|sslscan|sslyze|subfinder|tcpdump"
    r"|terrascan|testssl(?:\.sh)?|tfsec|tplmap|trivy|trufflehog|tshark|vulnx|wafw00f|wapiti"
    "|wfuzz|whatweb|wpscan|xsstrike|ysoserial|zap"
)
_TOOL = rf"(?<![\w./-])(?:{_TOOLS})(?![\w/-])"
_CANNOT = (
    r"(?:(?:could|can|did|was|were|is|are|has|have)(?:\s+not|n[’']t)|cannot"
    r"|(?:not\s+able|unable|failed)\s+to|not\s+possible\s+to)"
)

# The check did not run, in so many words. No context makes such a record a clean result.
_NOT_TESTED = re.compile(
    rf"""
      \b(?:not|never)[\s-]+(?:(?:been|be|yet|actually|fully|properly|really)\s+)*tested\b
    | n[’']t\s+(?:(?:been|be|actually|fully|properly|really)\s+)*tested\b
    | \b{_CANNOT}\s+(?:(?:be|actually|fully|properly)\s+)*test(?:ed)?\b(?!\s+positive)
    | \buntested\b
    | \btests?\s+(?:(?:was|were|is|has|have|could|did)\s+)?(?:not|never)\s+(?:(?:been|be)\s+)?
        (?:run|ran|performed|executed|conducted|possible|carried\s+out)\b
    | \btests?\s+(?:(?:was|were)\s+)?skipped\b
    | \bне\s+(?:был[оаи]?\s+)?(?:про)?тестировал\w*
    | \bне\s+(?:был[оаи]?\s+)?протестирован\w*
    | \bне\s+(?:был[оаи]?\s+)?провер(?:ен[оаы]?|ял\w*|ил\w*)\b
    | \b(?:не\s+удалось|не\s+смогл?[аио]?г?|невозможно|нельзя|не\s+получилось)\s+
        (?:было\s+)?(?:проверить|протестировать)\b
    | \b(?:проверк|тест)\w*\s+не\s+(?:был[оаи]?\s+)?
        (?:провод|провед|выполн|запуск|запущ|состоял)\w*
    """,
    re.IGNORECASE | re.VERBOSE,
)
# What an agent is told when its action was stopped, quoted as the evidence.
_REFUSED = re.compile("|".join(r"\s+".join(map(re.escape, r.split())) for r in REFUSALS), re.I)
# "Nothing was left untested" says the opposite.
_NOTHING_LEFT = re.compile(
    r"\b(?:no|nothing|none|not)\b[^.;,\n]{0,80}\b(?:left|remain(?:s|ed)?)\s+(?:untested|not\s+tested)\b"
    r"|\bне\s+осталось\b[^.;,\n]{0,80}",
    re.IGNORECASE,
)

_FILLER = (
    r"(?:[\s:()\"'`]+(?:the|a|tool|tools|binary|command|cli|scanner|itself|is|was|are|were|be"
    r"|has|been|also|both|and|or|currently|simply|there"
    r"|не\s+был[оаи]?|был[оаи]?|в\s+(?:песочнице|образе)|и|или|инструмент\w*|утилит\w*"
    rf"|{_TOOLS})){{0,8}}[\s:()\"'`,-]+"
)
_MISSING = r"""(?:
      not\s+(?:installed|available|present)
    | unavailable
    | (?:is|was|are|were)\s+(?:missing|absent)
    | (?:command\s+)?not\s+found(?=\s*(?:$|[^\w\s]|(?:so|in|on|and|hence|therefore)\b))
    | (?:could\s+not|cannot|can[’']t|couldn[’']t)\s+be\s+
        (?:installed|run|started|launched|found|used)
    | (?:failed|refused)\s+to\s+(?:install|run|start|launch)
    | не\s+установлен\w*
    | недоступ\w*
    | не\s+доступ\w*
    | не\s+найден\w*
    | отсутству\w*
    | не\s+(?:запуска|запусти|устанавлива|установи)\w*
)"""
# "The admin tool is not available without a login" is a finding about the target.
_NO_ACCESS = r"(?!\s+(?:to|for|without|unless|when|before|via|from|для|без)\b)"
_TOOL_MISSING = re.compile(
    rf"""
      {_TOOL}{_FILLER}{_MISSING}
    | \b(?:the\s+|required\s+|needed\s+|necessary\s+)*tools?\s+
        (?:is\s+|was\s+|are\s+|were\s+)?{_MISSING}{_NO_ACCESS}
    | \b(?:инструмент|утилит)\w*\s+(?:был[оаи]?\s+)?{_MISSING}{_NO_ACCESS}
    | \b{_CANNOT}\s+(?:install|run|start|launch|execute|use)\s+(?:the\s+)?{_TOOL}
    | \bне\s+удалось\s+(?:установить|запустить)\s+{_TOOL}
    | \b(?:не\s+установлен\w*|отсутству\w*|недоступ\w*|нет)\s+
        (?:инструмент\w*\s+|утилит\w*\s+)?{_TOOL}
    | ^\W*(?:(?:ba|z|da)?sh:\s*)?(?:line\s+\d+:\s*)?(?:[\w.-]+:\s*)?command\s+not\s+found\W*$
    | ^\W*команда\s+не\s+найдена\W*$
    """,
    re.IGNORECASE | re.VERBOSE,
)

# The missing program is something the test found out about the target.
_OUR_SIDE = re.compile(r"\b(?:sandbox|image|песочниц\w*|образ\w*)\b", re.IGNORECASE)
_PLACE = (
    r"(?:(?:on|in|at)\s+(?:(?:the|a|an|any|all|each|every|its|both)\s+)?(?:[\w-]+\s+)?"
    r"(?:target|host|server|remote|victim|pod|node|appliance|workstation|device|webroot)s?\b"
    r"|на\s+(?:[\w-]+\s+)?(?:цел|сервер|хост|узл|машин)\w*)"
)
_PLACED_AFTER = re.compile(rf"^\s*(?:anywhere\s+)?{_PLACE}", re.IGNORECASE)
_PLACED_BEFORE = re.compile(
    rf"(?:^|[.;,:]\s*|\bthat\s+|\bчто\s+){_PLACE}[\s,:]*(?:the\s+)?$", re.IGNORECASE
)
_FOUND_OUT = re.compile(
    r"\b(?:test|verif|confirm|check|show|prov|demonstrat|establish)\w*\s+(?:that|whether|if)\b"
    r"[^.;\n]*$"
    r"|\b(?:провер|убедил|подтвер|показа|установлен|выясн)\w*,?\s+(?:что|ли)\b[^.;\n]*$",
    re.IGNORECASE,
)
# Another way to run the check was found, and the evidence describes it.
_SUBSTITUTE = re.compile(
    r"\b(?:instead|manually|by\s+hand|alternative\w*|fallback|in\s+its\s+place|replaced"
    r"|вместо|вручную|заменил\w*)\b",
    re.IGNORECASE,
)


def not_tested_wording(evidence: str) -> str | None:
    """The words in ``evidence`` that say the check did not run, or ``None``."""
    if match := _REFUSED.search(evidence):
        return match.group(0)
    text = _NOTHING_LEFT.sub(" ", evidence)
    if match := _NOT_TESTED.search(text):
        return match.group(0)
    for match in _TOOL_MISSING.finditer(text):
        sentence_end = re.search(r"[.;\n](?:\s|$)", text[match.end() :])
        end = match.end() + sentence_end.start() if sentence_end else len(text)
        before, after = text[: match.start()], text[match.end() : end]
        about_target = not _OUR_SIDE.search(after) and (
            _PLACED_AFTER.match(after) or _PLACED_BEFORE.search(before) or _FOUND_OUT.search(before)
        )
        if not about_target and not _SUBSTITUTE.search(text):
            return " ".join(match.group(0).split())
    return None


def not_run_wording(outcome: str, evidence: str) -> str | None:
    """The words that say a check recorded as ``outcome`` did not run, or ``None``.

    The ledger, the matrix and a retest all ask here, so that they agree on what counts as tested.
    """
    if outcome in _CLEAN_OUTCOMES:
        return not_tested_wording(evidence)
    return TOOL_UNAVAILABLE if TOOL_UNAVAILABLE in evidence.lower() else None


def lacks_evidence(entry: dict[str, Any]) -> bool:
    """Whether ``entry`` claims that nothing was found without saying how that is known."""
    if entry.get("outcome") != "no_issue_found":
        return False
    evidence = re.sub(r"[\W_]+", "", str(entry.get("evidence") or "")).lower()
    return evidence in {"", "na", "none", "null", "tbd", "noevidence", "нет", "нд"}


__all__ = [
    "NO_EVIDENCE",
    "TOOL_UNAVAILABLE",
    "lacks_evidence",
    "not_run_wording",
    "not_tested_wording",
]
