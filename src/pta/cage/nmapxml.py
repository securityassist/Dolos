"""nmap's XML output, also when nmap was stopped halfway.

nmap writes each host's <host> element when that host is done. A scan stopped at its time
limit leaves the hosts it finished, followed by nothing: the document is not closed. Those
finished hosts are still true, and losing them would hide open ports (and fragile devices).
"""

from __future__ import annotations

END = "</nmaprun>"


def finished(text: str) -> bool:
    """nmap closed its report: every host it was given is in it."""
    return END in text


def salvage(text: str) -> str:
    """The report as nmap wrote it, or, cut off, the hosts it finished in a closed document.
    Empty when no host was finished."""
    if finished(text) or "<nmaprun" not in text:
        return text
    cut = text.rfind("</host>")
    return text[:cut + len("</host>")] + "\n" + END if cut != -1 else ""
