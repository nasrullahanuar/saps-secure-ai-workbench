"""Role-scoped retrieval from rendered in-app help pages for the local help bot."""

from html.parser import HTMLParser
import re


class _ManualText(HTMLParser):
    _BLOCKS = {"address", "article", "br", "dd", "div", "dt", "h1", "h2", "h3", "h4",
               "li", "p", "section", "summary", "td", "th", "tr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skip_depth = 0
        self.manual_depth = 0

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "div" and "manual" in attributes.get("class", "").split() and self.manual_depth == 0:
            self.manual_depth = 1
        elif tag == "div" and self.manual_depth:
            self.manual_depth += 1
        if tag in {"script", "style", "svg"}:
            self.skip_depth += 1
        if self.manual_depth and self.skip_depth == 0 and tag in self._BLOCKS:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in {"script", "style", "svg"} and self.skip_depth:
            self.skip_depth -= 1
        if self.manual_depth and self.skip_depth == 0 and tag in self._BLOCKS:
            self.parts.append("\n")
        if tag == "div" and self.manual_depth:
            self.manual_depth -= 1

    def handle_data(self, data):
        if self.manual_depth and self.skip_depth == 0:
            self.parts.append(data)


def manual_passages(rendered_html: str) -> list[str]:
    parser = _ManualText()
    parser.feed(rendered_html)
    text = "\n".join(re.sub(r"\s+", " ", part).strip() for part in parser.parts)
    return [line for line in text.splitlines() if len(line) >= 24]


def retrieve_manual_context(question: str, documents: dict[str, str], *, limit: int = 7000) -> tuple[str, list[str]]:
    """Return the best role-authorized manual passages without consulting engagement files."""
    terms = {
        term for term in re.findall(r"[a-z0-9]{3,}", question.lower())
        if term not in {"about", "and", "app", "are", "can", "does", "for", "from", "how",
                        "into", "need", "please", "the", "this", "what", "when", "where", "with", "you"}
    }
    scored: list[tuple[int, str, str]] = []
    for source_id, content in documents.items():
        for passage in manual_passages(content):
            words = set(re.findall(r"[a-z0-9]{3,}", passage.lower()))
            score = len(terms & words)
            if score:
                scored.append((score, source_id, passage))
    scored.sort(key=lambda item: (-item[0], len(item[2])))
    chosen: list[tuple[str, str]] = []
    source_ids: list[str] = []
    used = 0
    for _score, source_id, passage in scored:
        item = (source_id, passage)
        if item in chosen:
            continue
        rendered = f"[{source_id}] {passage}"
        if used + len(rendered) > limit:
            continue
        chosen.append(item)
        source_ids.append(source_id)
        used += len(rendered)
        if len(chosen) >= 12:
            break
    if not chosen:
        source_id, content = next(iter(documents.items()))
        chosen = [(source_id, passage) for passage in manual_passages(content)[:5]]
        source_ids = [source_id] if chosen else []
    return "\n".join(f"[{source_id}] {passage}" for source_id, passage in chosen)[:limit], list(dict.fromkeys(source_ids))
