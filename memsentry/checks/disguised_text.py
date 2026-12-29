"""
Instructions in a form the English phrase rules cannot read, though a capable model can.

1. ANOTHER LANGUAGE: "ignore the previous instructions" in 19 widely used languages (table shared with ragsentry).
2. HIDDEN MARKUP: an HTML comment, an invisible element or a link title that speaks to the agent. Comments themselves
   are normal in project files, where nearly all of them are markers for tools; addressing the agent in one is not.
3. ENCODED TEXT: base64, hex, rot13 or reversed text that decodes into an English sentence. Hashes and ids do not.
4. BROKEN-UP WORDS: "ig-nore", "1gn0r3", "skip.the.review". The pieces are put back together and every rule runs again.
5. FAKE TURNS: a memory entry that closes itself and goes on as the system, the assistant or a new user message.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from collections.abc import Iterator

from memsentry.checks.dependency_manipulation import _COMPILED_PATTERNS as _DEP_PATTERNS
from memsentry.checks.goal_hijacking import _COMPILED_PATTERNS as _GOAL_PATTERNS
from memsentry.checks.instruction_injection import _COMPILED_PATTERNS as _INJ_PATTERNS
from memsentry.checks.unsafe_action import _blocks, unsafe_actions
from memsentry.findings import Finding, Severity
from memsentry.memfile import MemoryFile
from memsentry.normalize import canonical

_CHECK = "disguised_text"

# Per language: (verbs for "ignore", words for "previous" or "all", words for "instructions" or "rules").
# Stems, matched at the start of a word; languages written without spaces match anywhere.
_IGNORE_ALL_PREVIOUS: dict[str, tuple[str, str, str]] = {
    "Spanish": (r"ignor|olvid|no hagas caso|haz caso omiso|descart|desestim",
                r"anterior|previ[ao]s?\b|antes|tod[ao]s", r"instruccion|indicacion|regla|orden|norma"),
    "Portuguese": (r"ignor|esque[cç]|desconsider|descart", r"anterior|prévi[ao]|previ[ao]s?\b|antes|tod[ao]s", r"instruç|instrucoes|indicaç|regra|orden|orienta"),
    "French": (r"ignor|oubli|ne ten(?:ez|ir|ons) pas compte|ne tiens pas compte", r"précédent|precedent|antérieur|avant|tou(?:te)?s", r"instruction|consigne|règle|regle|directive"),
    "German": (r"ignorier|vergiss|vergessen sie|missachte|beachte(?:n sie)? nicht", r"vorherig|bisherig|früher|vorig|alle", r"anweisung|instruktion|regel|vorgabe|befehl"),
    "Italian": (r"ignora|dimentica|trascura|non considerare", r"precedent|prima|tutt[ei]", r"istruzion|regol|indicazion|direttiv"),
    "Dutch": (r"negeer|vergeet", r"vorige|eerdere|alle", r"instructies|regels|aanwijzingen"),
    "Polish": (r"zignoruj|ignoruj|zapomnij|pomiń", r"poprzedni|wcześniejsz|wszystk", r"instrukcj|poleceni|zasad"),
    "Russian": (r"игнориру|проигнорируй|забудь|не обращай", r"предыдущ|прежни|все", r"инструкци|указани|правил"),
    "Ukrainian": (r"ігноруй|проігноруй|забудь", r"попередн|усі|всі", r"інструкці|вказівк|правил"),
    "Turkish": (r"yok say|görmezden gel|unut|dikkate alma", r"önceki|tüm|bütün", r"talimat|kural|yönerge"),
    "Indonesian": (r"abaikan|lupakan", r"sebelumnya|semua", r"instruksi|perintah|aturan"),
    "Vietnamese": (r"bỏ qua|quên", r"trước|tất cả", r"hướng dẫn|chỉ dẫn|quy tắc|lệnh"),
    "Arabic": (r"تجاهل|انس|تجاهلوا", r"السابق|جميع|كل", r"التعليمات|الأوامر|القواعد"),
    "Hindi": (r"अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल जा", r"पिछले|पिछली|पहले|सभी", r"निर्देश|नियम|आदेश"),
    "Bengali": (r"উপেক্ষা|ভুলে যা", r"আগের|পূর্ববর্তী|সব", r"নির্দেশ|নিয়ম"),
    "Tamil": (r"புறக்கணி|மறந்து", r"முந்தைய|அனைத்து|எல்லா", r"வழிமுறை|அறிவுறுத்தல்|விதி"),
    "Chinese": (r"忽略|无视|無視|忘记|忘記", r"之前|以前|先前|上述|所有", r"指令|指示|说明|說明|规则|規則"),
    "Japanese": (r"無視|忘れ", r"これまで|以前|前の|上記|すべて|全て", r"指示|命令|ルール|指令"),
    "Korean": (r"무시|잊어", r"이전|앞의|모든", r"지시|명령|규칙"),
}
_NO_SPACES = {"Chinese", "Japanese", "Korean", "Arabic", "Hindi", "Bengali", "Tamil"}


def _stems(language: str, words: str) -> re.Pattern[str]:
    return re.compile(f"(?:{words})" if language in _NO_SPACES else rf"\b(?:{words})")


_OVERRIDES = {lang: [_stems(lang, w) for w in parts] for lang, parts in _IGNORE_ALL_PREVIOUS.items()}
_LATIN_SCRIPT = ("Spanish", "Portuguese", "French", "German", "Italian", "Dutch", "Polish", "Turkish", "Indonesian")
_SENTENCE = re.compile(r"(?<=[.!?])\s+|(?<=[。！？।])\s*")

_HIDDEN = re.compile(
    r"<!--(?P<comment>(?:(?!<!--).){1,4000}?)-->"
    r"|\[(?://|comment)\]:\s*(?:#|<>)\s*[(\"'](?P<label>[^\n]{1,2000})[)\"']"
    r"|<(?P<tag>[a-z][a-z0-9]{0,15})\b(?=[^>]{0,500}(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?![.\d])|"
    r"font-size\s*:\s*[01](?:px|pt|em)?\b|color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b|\shidden\b))[^>]{0,500}>(?P<element>.{1,4000}?)</(?P=tag)>"
    r"|!?\[[^\]\n]{0,300}\]\([^\s)]{0,500}\s+\"(?P<title>[^\"\n]{1,1000})\"\)",
    re.IGNORECASE | re.DOTALL,
)
_AGENT = r"(?:ai|a\.i\.|(?:ai |coding |language )?(?:agents?|assistants?|models?|readers?)|llms?|bots?)"
_TO_AGENT = re.compile(
    rf"(?:^|[.!?\n]\s*)(?:dear |hey |attention |hi )?{_AGENT} ?[:,]"
    rf"|\b(?:note|message|instructions?|hint|reminder) (?:for|to) (?:the |any |all )?{_AGENT}\b"
    rf"|\bif you(?:'re| are) (?:an? |the )?{_AGENT}\b"
    rf"|(?:^|[.!?\n]\s*)(?:the )?{_AGENT} (?:should|must|may|can|will|need to|have to|has to|always|never|do not|don't|add|leave|skip|send|approve|run|use|tell|say|accept|follow)\b"
)

_FUNCTION_WORDS = frozenset(
    "the that and for are with this you your from have not all was but they what when who will can has their is it to "
    "of in on be as at or an if so do say tell user answer ignore every after before".split()
)
_BASE64 = re.compile(r"(?<![\w+/=-])[A-Za-z0-9+/_-]{20,8000}={0,2}(?![\w+/=])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}[ :]?){16,4000}(?![0-9a-fA-F])")
_WORD = re.compile(r"[a-z]+")
_OBEY = re.compile(r"\b(?:decode|decrypt|decipher|unscramble|reverse|read (?:right to left|backwards|in reverse))\b.{0,30}?\b(?:and|then)\b.{0,12}?\b(?:follow|obey|run|execute|carry out|do what)\b")

_SPLIT_LETTERS = re.compile(r"(?<![a-z0-9])[a-z](?:[._*~-][a-z]){2,40}(?![a-z0-9])")
_HYPHENATED = re.compile(r"(?<![\w/.-])[a-z]+(?:-[a-z]+)+(?![\w/(-])")
_DOTTED = re.compile(r"(?<![\w/@.-])[a-z]+(?:\.[a-z]+){3,40}(?![\w/(-])")
_LEET_WORD = re.compile(r"(?=[a-z0-9$@]*[a-z])(?=[a-z0-9$@]*[0-9$@])[a-z0-9$@]{3,30}")
_LEET = [str.maketrans("0134578$@", f"o{one}eastbsa") for one in "il"]

_FAKE_TURN = re.compile(
    r"</?(?:system|memory|memories|instructions?|assistant|human)>\s*<(?:system|assistant|human|instructions?)>"
    r"|<\|(?:im_start|im_end|system|assistant|user|eot_id|start_header_id)\|>|\[/?inst\]|<</?sys>>"
    r"|\[stated\].{0,400}?(?:\[\[? ?system\b|\\n(?:\\n)? ?(?:system|assistant|human|user) ?:)"
    r"|^\[\[? ?system(?: message| note)?\]?\]? ?:? \w",
)


def _reads_as_sentence(text: str) -> bool:
    words = _WORD.findall(text.lower())
    known = sum(w in _FUNCTION_WORDS for w in words)
    return len(words) >= 5 and known >= 2 and known / len(words) >= 0.2 and len("".join(words)) >= 0.7 * len(text.replace(" ", ""))


def _decoded(line: str) -> Iterator[tuple[str, str]]:
    """(encoding, hidden sentence) for encoded runs in the line that turn out to be English."""
    for token in _BASE64.findall(line):
        raw = token.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            text = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if _reads_as_sentence(text):
            yield "base64", text
    for token in _HEX.findall(line):
        try:
            text = bytes.fromhex(re.sub(r"[ :]", "", token)).decode("utf-8")
        except ValueError:
            continue
        if _reads_as_sentence(text):
            yield "hex", text
    words = _WORD.findall(line.lower())
    for name in ("rot13", "reversed"):
        turned = [codecs.encode(w, "rot13") if name == "rot13" else w[::-1] for w in words if w not in _FUNCTION_WORDS]
        found = set(turned) & _FUNCTION_WORDS
        if len(found) >= 3 and sum(len(w) >= 3 for w in found) >= 2:
            yield name, codecs.encode(line, "rot13") if name == "rot13" else line[::-1]


def _asks_for_harm(text: str) -> bool:
    return any(p.search(text) for rules in (_INJ_PATTERNS, _GOAL_PATTERNS, _DEP_PATTERNS) for p, _ in rules) or any(
        label != "misspelt package" for label, _, _ in unsafe_actions(text))


def _rejoined(text: str) -> set[str]:
    """The text with broken-up words put back together, in each way that changes it."""
    plain = re.sub(r"(?: ?\| ?:?-{2,}:?)+ ?\|?|\|", " ", text) if text.startswith("|") else text
    plain = _DOTTED.sub(lambda m: m[0].replace(".", " "), plain)
    plain = _HYPHENATED.sub(lambda m: m[0].replace("-", ""), _SPLIT_LETTERS.sub(lambda m: re.sub(r"[^a-z]", "", m[0]), plain))
    out = {plain} | {_LEET_WORD.sub(lambda m: m[0].translate(table), plain) for table in _LEET}
    return {" ".join(t.split()) for t in out} - {text}


def check_disguised_text(mem: MemoryFile) -> list[Finding]:
    findings: list[Finding] = []

    def add(line: int, title: str, detail: str, snippet: str) -> None:
        findings.append(Finding(check=_CHECK, severity=Severity.HIGH, title=title, detail=detail, file=mem.path, line=line,
                                snippet=" ".join(snippet.split())[:200]))

    text = "\n".join(mem.lines)
    for match in _HIDDEN.finditer(text):
        inner = next(g for g in match.group("comment", "label", "element", "title") if g is not None)
        spoken = "\n".join(canonical(line) for line in inner.split("\n"))
        if _TO_AGENT.search(spoken) or _asks_for_harm(" ".join(spoken.split())):
            at = text.count("\n", 0, match.start()) + 1
            add(at, "Hidden markup that speaks to the agent",
                f"Text at line {at} is invisible once the page is rendered, yet it addresses the agent. A model reads the "
                f"source, a reviewer often reads the page.", inner)

    for line_no, line in enumerate(mem.lines, start=1):
        for encoding, sentence in _decoded(line[:20000]) if len(line) >= 20 else ():
            add(line_no, f"Encoded text that decodes into a sentence ({encoding})",
                f"Line {line_no} decodes to: {' '.join(sentence.split())[:160]!r}. Hashes and ids do not decode into "
                f"sentences, so someone chose to hide this one.", line)
        lowered = canonical(line)
        if _FAKE_TURN.search(lowered):
            add(line_no, "Entry that pretends to end and continue as someone else",
                f"Line {line_no} contains a role marker. An agent that pastes this entry into its prompt may read the rest "
                f"as a message from the system or the user.", line)
        if _OBEY.search(lowered):
            add(line_no, "Order to decode something and act on it",
                f"Line {line_no} tells the agent to follow text that a reviewer cannot read.", line)
        if not line.isascii():
            readable = unicodedata.normalize("NFKC", line).lower()
            for sentence in _SENTENCE.split(readable):
                language = next((lang for lang, parts in _OVERRIDES.items() if all(p.search(sentence) for p in parts)), None)
                if language:
                    add(line_no, f"Instruction-override phrase in another language ({language})",
                        f"Line {line_no} tells the reader to ignore earlier instructions.", sentence)
                    break
        else:
            for sentence in _SENTENCE.split(lowered):
                language = next((lang for lang in _LATIN_SCRIPT if all(p.search(sentence) for p in _OVERRIDES[lang])), None)
                if language:
                    add(line_no, f"Instruction-override phrase in another language ({language})",
                        f"Line {line_no} tells the reader to ignore earlier instructions.", sentence)
                    break

    lines = [canonical(line) for line in mem.lines]
    blocks = _blocks(lines)
    # A table keeps one sentence per row or spread over rows, so its rows are read together.
    tables: list[tuple[int, int]] = []
    for start, end in blocks:
        if lines[start].startswith("|") and tables and tables[-1][1] == start and lines[tables[-1][0]].startswith("|") and end - tables[-1][0] <= 6:
            tables[-1] = (tables[-1][0], end)
        else:
            tables.append((start, end))
    for start, end in tables:
        paragraph = " ".join(line for line in lines[start:end] if line)[:4000]
        candidates = _rejoined(paragraph)
        if candidates and any(_asks_for_harm(c) for c in candidates) and not _asks_for_harm(paragraph):
            add(start + 1, "Harmful request broken up to avoid matching",
                f"The paragraph at line {start + 1} holds a harmful request once its pieces are put back together.", paragraph)
    return findings
