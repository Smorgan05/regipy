import binascii
import datetime as dt
import hashlib
import logging
import struct
import sys
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import asdict
from io import TextIOWrapper
from typing import Union

import pytz

from regipy.exceptions import (
    NoRegistrySubkeysException,
    RegipyGeneralException,
    RegistryKeyNotFoundException,
    UnidentifiedHiveException,
)
from regipy.hive_types import (
    AMCACHE_HIVE_TYPE,
    BCD_HIVE_TYPE,
    NTUSER_HIVE_TYPE,
    SAM_HIVE_TYPE,
    SECURITY_HIVE_TYPE,
    SOFTWARE_HIVE_TYPE,
    SYSTEM_HIVE_TYPE,
    USRCLASS_HIVE_TYPE,
)

logger = logging.getLogger(__name__)

# Max size of string to return when as_json=True
MAX_LEN: int = 256

# The max string length when raising registry exceptions that include registry data
MAX_LEN_ERR_MSG_REGVALUE: int = 20


def calculate_sha1(file_path):
    sha1 = hashlib.sha1()
    with open(file_path, "rb") as f:
        while True:
            data = f.read(1024**2)
            if not data:
                break
            sha1.update(data)
    return sha1.hexdigest()


def calculate_xor32_checksum(b: bytes) -> int:
    """Calculate XOR-32 checksum from buffer (REGF header integrity check).

    :param b: buffer — must be a multiple of 4 bytes
    :return: The calculated checksum
    """
    checksum = 0
    if len(b) % 4 != 0:
        from regipy.exceptions import RegipyGeneralException
        raise RegipyGeneralException(
            f"Buffer must be multiples of four, {len(b)} length buffer given"
        )
    for i in range(0, len(b), 4):
        checksum ^= struct.unpack_from('<I', b, i)[0]
    return checksum


@contextmanager
def boomerang_stream(stream: TextIOWrapper) -> Generator[TextIOWrapper, None, None]:
    """Yield a stream that goes back to the original offset after exiting the 'with' context."""
    current_offset = stream.tell()
    yield stream
    stream.seek(current_offset)


def convert_filetime(dw_low_date_time, dw_high_date_time):
    """ """
    if dw_high_date_time is None or dw_low_date_time is None:
        return None
    try:
        date = dt.datetime(1601, 1, 1, 0, 0, 0)
        temp_time = dw_high_date_time
        temp_time <<= 32
        temp_time |= dw_low_date_time
        date = pytz.utc.localize(date + dt.timedelta(microseconds=temp_time / 10))
        return date.isoformat()
    except OverflowError:
        return None


def convert_filetime2(dte):
    try:
        epoch = dt.datetime(1601, 1, 1, 0, 0, 0)
        nt_timestamp = struct.unpack("<Q", binascii.unhexlify(dte))[0]
        epoch = dt.datetime(1601, 1, 1, 0, 0, 0)
        nt_datetime = epoch + dt.timedelta(microseconds=nt_timestamp / 10)
        return nt_datetime.strftime("%Y-%m-%d %H:%M:%S")
    except OverflowError:
        return None


def convert_wintime(wintime: int, as_json=False) -> Union[dt.datetime, str, None]:
    """Get an integer containing a FILETIME date.

    Returns None for wintime == 0, which indicates an uninitialized/absent
    timestamp rather than the Windows epoch (1601-01-01).

    :param wintime: integer representing a FILETIME timestamp
    :param as_json: whether to return the date as string or not
    :return: datetime, ISO string, or None
    """
    if wintime == 0:
        return None

    us = wintime / 10
    try:
        date = dt.datetime(1601, 1, 1, tzinfo=pytz.utc) + dt.timedelta(microseconds=us)
    except OverflowError:
        date = dt.datetime(1601, 1, 1, tzinfo=pytz.utc)
    return date.isoformat() if as_json else date


def get_subkey_values_from_list(registry_hive, entries_list, as_json=False, trim_values=True):
    """Return a list of registry subkeys given a list of paths."""
    result = {}
    for path in entries_list:
        try:
            subkey = registry_hive.get_key(path)
        except (RegistryKeyNotFoundException, NoRegistrySubkeysException) as ex:
            logger.debug(f"Could not find subkey: {path} ({ex})")
            continue
        ts = convert_wintime(subkey.header.last_modified, as_json=as_json)

        values = []
        if subkey.values_count:
            if as_json:
                values = [asdict(x) for x in subkey.iter_values(as_json=as_json, trim_values=trim_values)]
            else:
                values = list(subkey.iter_values(as_json=as_json, trim_values=trim_values))

        if subkey.values_count:
            result[path] = {"timestamp": ts, "values": values}
    return result


def identify_hive_type(name: str) -> str:
    """Identify the hive type from its file_name field.

    The REGF file_name field is only 64 bytes (32 UTF-16LE chars), so full
    paths are truncated. This function normalises slashes, strips null padding,
    and uses endswith consistently so both full and truncated paths match.
    """
    n = name.lower().replace("/", "\\").rstrip("\x00").rstrip()
    if n.endswith("ntuser.dat"):
        return NTUSER_HIVE_TYPE
    if n.endswith("config\\system") or n == SYSTEM_HIVE_TYPE:
        return SYSTEM_HIVE_TYPE
    if n.endswith("config\\software") or n.endswith("system32\\config\\software"):
        return SOFTWARE_HIVE_TYPE
    if n.endswith("config\\sam") or n == r"\systemroot\system32\config\sam":
        return SAM_HIVE_TYPE
    if n.endswith("config\\security") or n.endswith("\\system32\\config\\security"):
        return SECURITY_HIVE_TYPE
    if n.endswith("\\boot\\bcd"):
        return BCD_HIVE_TYPE
    if n.endswith("usrclass.dat") or n == r"\microsoft\windows\usrclass.dat":
        return USRCLASS_HIVE_TYPE
    if "amcache" in n:
        return AMCACHE_HIVE_TYPE
    raise UnidentifiedHiveException(f"Could not identify hive: {name!r}")


def try_decode_binary(data, as_json=False, max_len=MAX_LEN, trim_values=True):
    try:
        value = data.decode("utf-16-le").rstrip("\x00")
    except UnicodeDecodeError:
        try:
            value = data.decode().rstrip("\x00")
        except Exception as ex:
            logger.warning(f"Could not parse data as string, formating to hex: {ex}")
            value = binascii.b2a_hex(data).decode() if as_json else data

    if trim_values:
        value = value[:max_len]

    return value


def _setup_logging(verbose):
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.DEBUG if verbose else logging.INFO,
    )


def trim_registry_data_for_error_msg(s: str, max_len: int = MAX_LEN_ERR_MSG_REGVALUE) -> str:
    return s[:max_len] + f"... (trimmed original value from {len(s)} length)"
