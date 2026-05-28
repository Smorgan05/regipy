from typing import Any

from construct import Int64ub

from regipy.structs import ACE, ACL, SID


def convert_sid(sid: Any, strip_rid: bool = False) -> str:
    identifier_authority = Int64ub.parse(b"\x00\x00" + sid.identifier_authority)
    sub_authorities = sid.subauthority[:-1] if strip_rid else sid.subauthority
    sub_identifier_authorities = "-".join(str(x) for x in sub_authorities)
    return f"S-{sid.revision}-{identifier_authority}-{sub_identifier_authorities}"


def get_acls(s):
    """Parse ACL and ACE records from a BytesIO stream.

    Wraps every parse call in try/except so a corrupt ace_count or a
    malformed ACE (size < 8 → negative Bytes length) returns a partial
    list rather than propagating an unhandled exception.
    """
    aces = []
    try:
        dacl = ACL.parse_stream(s)
    except Exception as ex:
        return aces

    for _ in range(dacl.ace_count):
        try:
            parsed_ace = ACE.parse_stream(s)
            ace_sid = SID.parse(parsed_ace.sid)
            aces.append(
                {
                    "ace_type": str(parsed_ace.type),
                    "flags": dict(parsed_ace.flags),
                    "access_mask": dict(parsed_ace.access_mask),
                    "sid": convert_sid(ace_sid),
                }
            )
        except Exception as ex:
            # Truncated ACE list — return what was successfully parsed.
            break

    return aces
