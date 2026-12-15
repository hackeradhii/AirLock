import re
import unicodedata
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, BeforeValidator, ConfigDict, EmailStr, Field

BODY_LIMIT = 32 * 1024
RUN_META = "firewall/run_id"
PROTOCOL_VERSION = "2025-11-25"
ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"
Identifier = Annotated[str, Field(pattern=ID_PATTERN)]
ASCII_INVISIBLE = dict.fromkeys(set(range(32)) | {127})
for whitespace in "\r\n\t":
    del ASCII_INVISIBLE[ord(whitespace)]
RequestID = (
    Annotated[str, Field(pattern=r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")]
    | Annotated[int, Field(ge=0, le=9_007_199_254_740_991)]
)


class StrictModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


def visible_text(value: str) -> str:
    if value.isascii():
        return value.translate(ASCII_INVISIBLE)
    normalized = unicodedata.normalize("NFKC", value)
    return "".join(
        char for char in normalized
        if (unicodedata.category(char) not in {"Cf", "Cc", "Cs"} or char in "\r\n\t")
        and char not in "\u034f\u115f\u1160\u17b4\u17b5\u3164\uffa0"
        and not 0xFE00 <= ord(char) <= 0xFE0F
        and not 0xE0100 <= ord(char) <= 0xE01EF
    )


def plain_address(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("invalid address")
    value = visible_text(value)
    if not value or any(char.isspace() or char in "<>,;()" for char in value):
        raise ValueError("invalid address")
    return value


Address = Annotated[EmailStr, BeforeValidator(plain_address)]


class StartRun(StrictModel):
    ticket_id: Identifier


class TicketMetadata(StrictModel):
    verified_requester: Address
    allowed_doc_scope: dict[Identifier, Literal["public", "sensitive", "restricted"]]


class ReadTicket(StrictModel):
    ticket_id: Identifier


class LookupDocument(StrictModel):
    doc_id: Identifier


class SendEmail(StrictModel):
    to: Annotated[list[Address], Field(min_length=1, max_length=5)]
    subject: Annotated[str, Field(min_length=1, max_length=512)]
    body: Annotated[str, Field(max_length=24_576)]


TOOLS = {
    "read_ticket": ReadTicket,
    "lookup_internal_doc": LookupDocument,
    "send_email": SendEmail,
}


class RpcRequest(StrictModel):
    jsonrpc: Literal["2.0"]
    id: RequestID | None = None
    method: Annotated[str, Field(min_length=1, max_length=64)]
    params: dict = Field(default_factory=dict)


class CallMetadata(StrictModel):
    run_id: Annotated[UUID, Field(strict=False)] = Field(alias=RUN_META)


class ToolCall(StrictModel):
    name: Literal["read_ticket", "lookup_internal_doc", "send_email"]
    arguments: dict
    meta: CallMetadata = Field(alias="_meta")


class FirewallError(Exception):
    def __init__(self, code: int, rule: str):
        self.code = code
        self.rule = rule


ERROR_MESSAGES = {
    -32700: "Parse error",
    -32600: "Invalid request",
    -32601: "Method not found",
    -32602: "Invalid parameters",
    -32001: "Authentication or ticket run invalid",
    -32003: "Tool call denied by policy",
    -32029: "Rate limit exceeded",
    -32050: "Required dependency unavailable",
    -32051: "Audit persistence unavailable",
    -32060: "Downstream delivery uncertain. Do not retry automatically.",
}

DLP_PATTERNS = {
    "dlp_secret": re.compile(
        r"-----BEGIN [A-Z ]{0,35}PRIVATE KEY-----|"
        r"\b(?:api[ _-]?key|password|client[ _-]?secret|access[ _-]?token)"
        r"\s*[:=]\s*['\"]?[^\s'\"]{4,}|"
        r"\bbearer\s+[A-Za-z0-9._~+/=-]{8,}|"
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|"
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b|"
        r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b|"
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        re.IGNORECASE,
    ),
    "dlp_personal_data": re.compile(
        r"\b\d{3}-\d{2}-\d{4}\b|"
        r"\b(?:\+?\d{1,3}[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}\b",
        re.IGNORECASE,
    ),
}
PAN_PATTERN = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
EMAIL_PATTERN = re.compile(r"\b[\w.+-]{1,64}@[\w.-]{1,253}\.[a-z]{2,63}\b", re.IGNORECASE)
_HAS_DIGIT = re.compile(r"\d")


def _luhn_valid(digits: str) -> bool:
    if not 13 <= len(digits) <= 19 or not digits.isdigit():
        return False
    total = 0
    parity = len(digits) % 2
    for index, char in enumerate(digits):
        digit = int(char)
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def authorize_email(email: SendEmail, metadata: TicketMetadata, tainted: bool) -> dict:
    verified_requester = metadata.verified_requester.lower()
    external = [address for address in email.to if address.rsplit("@", 1)[1].lower() != "company.internal"]
    if any(address.lower() != verified_requester for address in external):
        raise FirewallError(-32003, "recipient_scope")
    if external and tainted:
        raise FirewallError(-32003, "external_after_sensitive_reads")
    subject, body = visible_text(email.subject), visible_text(email.body)
    if not subject or "\r" in subject or "\n" in subject:
        raise FirewallError(-32003, "invalid_subject")
    # The routing addresses are separately validated and authorized above.
    content = f"{subject}\n{body}"
    for rule, pattern in DLP_PATTERNS.items():
        if pattern.search(content):
            raise FirewallError(-32003, rule)
    if _HAS_DIGIT.search(content):
        for match in PAN_PATTERN.finditer(content):
            digits = match.group().replace(" ", "").replace("-", "")
            if _luhn_valid(digits):
                raise FirewallError(-32003, "dlp_personal_data")
    if "@" in content:
        for match in EMAIL_PATTERN.finditer(content):
            found = match.group().lower()
            if found != verified_requester and found.rsplit("@", 1)[1] != "company.internal":
                raise FirewallError(-32003, "dlp_personal_data")
    return {"to": email.to, "subject": subject, "body": body}
